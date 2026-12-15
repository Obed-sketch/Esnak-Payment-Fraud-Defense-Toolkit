"""Guardrails for AI agents that make payments.

Singapore's central bank is sandboxing "agentic money" — AI agents that
initiate payments and manage treasury. The question every finance team
must answer first: when an agent pays a vendor, who checks the payee?

This module is that check. An agent payment must pass, in order:
1. Kill switch — a human can stop all agent payments instantly.
2. Scoped permissions — the agent may only pay allowlisted payees.
3. Limits — per-transaction and daily caps the agent cannot exceed.
4. Payee verification — bank details must match the verified record;
   a changed account is refused, not "updated" by the agent.
5. Human-approval threshold — above it, a person must approve.
Every attempt, allowed or refused, is written to a hash-chained,
append-only audit log, so tampering with history is detectable.

Example:
    >>> guard = AgentPaymentGuard(agent_id="ap-agent-1",
    ...                           allowed_payees={"Acme Supplies": "GB29..."},
    ...                           per_transaction_limit=5_000,
    ...                           daily_limit=20_000,
    ...                           human_approval_threshold=2_500)
    >>> decision = guard.authorize("Acme Supplies", "GB29...", 1_200)
    >>> decision.allowed
    True
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Optional


@dataclass
class AgentDecision:
    allowed: bool
    reasons: list[str]
    requires_human_approval: bool = False


@dataclass
class AuditRecord:
    sequence: int
    timestamp: str
    agent_id: str
    payee: str
    amount: float
    allowed: bool
    reasons: list[str]
    previous_hash: str
    record_hash: str = ""

    def compute_hash(self) -> str:
        payload = json.dumps({
            "sequence": self.sequence, "timestamp": self.timestamp,
            "agent_id": self.agent_id, "payee": self.payee,
            "amount": self.amount, "allowed": self.allowed,
            "reasons": self.reasons, "previous_hash": self.previous_hash,
        }, sort_keys=True).encode()
        return hashlib.sha256(payload).hexdigest()


class AgentPaymentGuard:
    """Authorize (or refuse) payments initiated by an AI agent."""

    def __init__(self, agent_id: str,
                 allowed_payees: dict[str, str],
                 per_transaction_limit: float,
                 daily_limit: float,
                 human_approval_threshold: float):
        """
        ``allowed_payees`` maps payee name -> verified bank account
        identifier (IBAN/account number as recorded through vendor
        verification). The agent can never add payees or change accounts.
        """
        self.agent_id = agent_id
        self.allowed_payees = dict(allowed_payees)
        self.per_transaction_limit = per_transaction_limit
        self.daily_limit = daily_limit
        self.human_approval_threshold = human_approval_threshold
        self._kill_switch = False
        self._spent_today: dict[date, float] = {}
        self.audit_log: list[AuditRecord] = []

    # -- human controls ---------------------------------------------------
    def engage_kill_switch(self) -> None:
        """Stop all agent payments immediately."""
        self._kill_switch = True

    def release_kill_switch(self) -> None:
        self._kill_switch = False

    @property
    def kill_switch_engaged(self) -> bool:
        return self._kill_switch

    # -- authorization ----------------------------------------------------
    def authorize(self, payee: str, account: str, amount: float,
                  human_approved_by: Optional[str] = None,
                  today: Optional[date] = None) -> AgentDecision:
        """Decide whether the agent may pay ``amount`` to ``payee``.

        Refusals and approvals alike are audit-logged. An allowed payment
        counts against the daily limit immediately.
        """
        today = today or datetime.now(timezone.utc).date()
        reasons: list[str] = []
        requires_human = False

        if self._kill_switch:
            reasons.append("Kill switch engaged: all agent payments stopped.")
        elif amount <= 0:
            reasons.append("Amount must be positive.")
        elif payee not in self.allowed_payees:
            reasons.append(
                f"Payee '{payee}' is not in the agent's scoped permissions. "
                "New payees are added by humans through vendor verification, "
                "never by the agent.")
        elif _normalise_account(account) != _normalise_account(
                self.allowed_payees[payee]):
            reasons.append(
                f"Account for '{payee}' does not match the verified record. "
                "Bank-detail changes go through callback verification and "
                "a freeze — the agent must not pay changed details.")
        elif amount > self.per_transaction_limit:
            reasons.append(
                f"Amount {amount:,.2f} exceeds the per-transaction limit "
                f"{self.per_transaction_limit:,.2f}.")
        elif self._spent_today.get(today, 0.0) + amount > self.daily_limit:
            reasons.append(
                f"Daily limit {self.daily_limit:,.2f} would be exceeded "
                f"(already paid {self._spent_today.get(today, 0.0):,.2f} "
                "today).")
        elif amount > self.human_approval_threshold and not human_approved_by:
            requires_human = True
            reasons.append(
                f"Amount {amount:,.2f} is above the human-approval "
                f"threshold {self.human_approval_threshold:,.2f}; a person "
                "must approve before the agent pays.")

        allowed = not reasons
        if allowed:
            self._spent_today[today] = self._spent_today.get(today, 0.0) + amount
            reasons = ["Within scoped permissions and limits"
                       + (f"; approved by {human_approved_by}."
                          if human_approved_by else ".")]
        self._append_audit(payee, amount, allowed, reasons)
        return AgentDecision(allowed=allowed, reasons=reasons,
                             requires_human_approval=requires_human)

    # -- audit log ----------------------------------------------------------
    def _append_audit(self, payee: str, amount: float, allowed: bool,
                      reasons: list[str]) -> None:
        previous = self.audit_log[-1].record_hash if self.audit_log else "GENESIS"
        record = AuditRecord(
            sequence=len(self.audit_log) + 1,
            timestamp=datetime.now(timezone.utc).isoformat(),
            agent_id=self.agent_id, payee=payee, amount=amount,
            allowed=allowed, reasons=list(reasons), previous_hash=previous)
        record.record_hash = record.compute_hash()
        self.audit_log.append(record)

    def verify_audit_chain(self) -> bool:
        """Recompute every hash; False means history was tampered with."""
        previous = "GENESIS"
        for record in self.audit_log:
            if record.previous_hash != previous:
                return False
            if record.record_hash != record.compute_hash():
                return False
            previous = record.record_hash
        return True


def _normalise_account(account: str) -> str:
    return "".join(account.split()).upper()

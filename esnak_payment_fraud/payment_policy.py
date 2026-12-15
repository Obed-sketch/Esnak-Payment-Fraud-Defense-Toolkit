"""Payment approval policy engine.

Deepfake detections rose 165% in a year (Entrust, via the Eftsure brief):
a familiar face or voice on a call is no longer proof that a payment
request is genuine. This engine encodes the policy answers in code:

- Amount thresholds that require dual approval.
- A code word for voice/video payment requests (deepfake defense): the
  requester must state a pre-agreed word that is never written in email.
- A cooling-off period before a brand-new payee can be paid.
- A freeze on payments to a vendor whose bank details changed recently.

``evaluate`` returns allow / deny / escalate with human-readable reasons,
so the decision can be shown to staff and written to an audit log.

Example:
    >>> policy = PaymentPolicy(code_word="blue-harbour")
    >>> request = PaymentRequest(amount=250_000, payee="Land Seller LLC",
    ...                          requested_by="clerk", channel="email",
    ...                          payee_known_days=0)
    >>> decision = policy.evaluate(request)
    >>> decision.outcome        # 'escalate' — new payee, large amount
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Outcome(Enum):
    ALLOW = "allow"
    DENY = "deny"
    ESCALATE = "escalate"


@dataclass
class PaymentRequest:
    amount: float
    payee: str
    requested_by: str
    channel: str = "email"            # email | voice | video | portal | agent
    approvers: list[str] = field(default_factory=list)
    payee_known_days: int = 365       # how long the payee has been on file
    bank_details_changed_days_ago: Optional[int] = None
    code_word_given: Optional[str] = None
    wiring_change_requested: bool = False


@dataclass
class Decision:
    outcome: Outcome
    reasons: list[str]

    def __str__(self) -> str:
        joined = "; ".join(self.reasons) if self.reasons else "within policy"
        return f"{self.outcome.value.upper()}: {joined}"


@dataclass
class PaymentPolicy:
    """Configurable payment approval rules. Defaults suit a small business;
    tighten them to match your risk appetite and ALE math."""

    dual_approval_threshold: float = 10_000.0
    executive_threshold: float = 100_000.0   # needs a named executive too
    new_payee_cooling_off_days: int = 3
    bank_change_freeze_days: int = 3
    code_word: Optional[str] = None          # required for voice/video
    blocked_payees: frozenset[str] = frozenset()

    def evaluate(self, request: PaymentRequest) -> Decision:
        reasons: list[str] = []
        deny = False
        escalate = False

        if request.amount <= 0:
            return Decision(Outcome.DENY, ["Amount must be positive."])
        if request.payee.strip().lower() in {
                p.strip().lower() for p in self.blocked_payees}:
            return Decision(Outcome.DENY,
                            [f"Payee '{request.payee}' is on the blocklist."])

        # Voice/video requests: deepfake defense via a pre-agreed code word.
        if request.channel in ("voice", "video"):
            if not self.code_word:
                escalate = True
                reasons.append(
                    "Voice/video payment request but no code word is "
                    "configured — a familiar voice is not proof. Verify "
                    "out of band before paying.")
            elif not request.code_word_given or not hmac.compare_digest(
                    request.code_word_given.strip().lower(),
                    self.code_word.strip().lower()):
                deny = True
                reasons.append(
                    "Code word missing or incorrect for a voice/video "
                    "request. Treat as a possible deepfake and verify "
                    "through a known channel.")

        # Wiring-instruction changes never ride along with a payment.
        if request.wiring_change_requested:
            escalate = True
            reasons.append(
                "Request includes a wiring-instruction change. Route it "
                "through the vendor verification workflow (callback to the "
                "number on file, dual approval, freeze) — never pay to "
                "changed instructions on the strength of the same message.")

        # Recently changed bank details: freeze window.
        if (request.bank_details_changed_days_ago is not None
                and request.bank_details_changed_days_ago
                < self.bank_change_freeze_days):
            escalate = True
            reasons.append(
                f"Payee bank details changed "
                f"{request.bank_details_changed_days_ago} day(s) ago, inside "
                f"the {self.bank_change_freeze_days}-day freeze. Hold or "
                "pay the old account until the freeze expires.")

        # Brand-new payee cooling-off.
        if request.payee_known_days < self.new_payee_cooling_off_days:
            escalate = True
            reasons.append(
                f"Payee on file for {request.payee_known_days} day(s), "
                f"inside the {self.new_payee_cooling_off_days}-day "
                "cooling-off for new payees. Verify the payee out of band.")

        # Approval thresholds; requester never counts as an approver.
        distinct_approvers = {a for a in request.approvers
                              if a != request.requested_by}
        if request.amount >= self.dual_approval_threshold:
            if len(distinct_approvers) < 2:
                escalate = True
                reasons.append(
                    f"Amount {request.amount:,.2f} is at/above the "
                    f"dual-approval threshold "
                    f"({self.dual_approval_threshold:,.2f}) but only "
                    f"{len(distinct_approvers)} distinct approver(s) "
                    "recorded; two are required.")
        if request.amount >= self.executive_threshold:
            escalate = True
            reasons.append(
                f"Amount {request.amount:,.2f} is at/above the executive "
                f"threshold ({self.executive_threshold:,.2f}); a named "
                "executive must approve and the payment should be "
                "confirmed by callback to a known number.")

        if deny:
            return Decision(Outcome.DENY, reasons)
        if escalate:
            return Decision(Outcome.ESCALATE, reasons)
        return Decision(Outcome.ALLOW, reasons or ["Within policy."])

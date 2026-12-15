# `agent_guardrails.py` — Line by Line

I wrote this module as the checkpoint between an AI agent that wants to pay a vendor and the money actually moving: kill switch, scoped permissions, limits, payee verification, and a human-approval threshold, with every attempt written to a hash-chained audit log. It answers the "AI agents that pay" case in the Eftsure Cyber Brief for CFOs (Nov–Dec 2026) — Singapore's central bank is sandboxing agentic money, and the question every finance team must answer first is: when an agent pays a vendor, who checks the payee? My answer is that the check must be deterministic code the agent cannot talk its way around, not another prompt.

## The module docstring

```python
"""Guardrails for AI agents that make payments.
...
An agent payment must pass, in order:
1. Kill switch — a human can stop all agent payments instantly.
2. Scoped permissions — the agent may only pay allowlisted payees.
3. Limits — per-transaction and daily caps the agent cannot exceed.
4. Payee verification — bank details must match the verified record;
   a changed account is refused, not "updated" by the agent.
5. Human-approval threshold — above it, a person must approve.
Every attempt, allowed or refused, is written to a hash-chained,
append-only audit log, so tampering with history is detectable.
"""
```

The numbered list is the design. Order matters, and the code below follows this order exactly, so the docstring doubles as a spec you can test against. The sentence I care most about is "a changed account is refused, not 'updated' by the agent". A prompt-injected invoice will happily instruct an agent to update a vendor's bank details; the guardrail's job is to make that instruction worthless, because the agent has no code path that changes the verified record.

## Imports

```python
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Optional
```

Standard library only, as in the rest of the toolkit: `hashlib` for SHA-256, `json` for turning a record into stable bytes to hash, `datetime` for timestamps and daily-limit bookkeeping. I want this checkpoint to have zero third-party dependencies, because every dependency is code you must trust inside your payment path. (`field` is imported but not needed by the current dataclasses — harmless, and a reminder to prune imports when you adapt the file.)

## `AgentDecision`

```python
@dataclass
class AgentDecision:
    allowed: bool
    reasons: list[str]
    requires_human_approval: bool = False
```

The guard never returns a bare `True`/`False`. It returns a decision with `reasons` — because the agent, the operator, and the auditor all need to know *why*, and because "refused: account does not match the verified record" triggers a completely different response than "refused: daily limit reached". `requires_human_approval` is separate from `allowed` so the calling system can distinguish "no, never" from "not yet — get a person". That distinction is what lets a workflow pause for approval instead of failing the payment outright.

## `AuditRecord` and the hash chain

```python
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
```

Each record stores what was attempted, what was decided, and two hashes. `previous_hash` is the fingerprint of the record before it; `record_hash` is this record's own fingerprint. Linking each record to its predecessor is what makes the log a *chain*: change any earlier record and its hash changes, which breaks every link after it. `record_hash` defaults to `""` because of a chicken-and-egg problem — the hash is computed from the record's contents, so the record must exist before its hash does. You will see it filled in immediately after construction in `_append_audit`.

```python
    def compute_hash(self) -> str:
        payload = json.dumps({
            "sequence": self.sequence, "timestamp": self.timestamp,
            "agent_id": self.agent_id, "payee": self.payee,
            "amount": self.amount, "allowed": self.allowed,
            "reasons": self.reasons, "previous_hash": self.previous_hash,
        }, sort_keys=True).encode()
        return hashlib.sha256(payload).hexdigest()
```

Three details do the security work here. First, the payload includes `previous_hash`, so this record's fingerprint commits to the entire history before it, not just to itself. Second, `sort_keys=True` makes the JSON serialisation deterministic: dictionaries do not promise a meaningful order, and if the same record serialised two different ways, the same record would hash two different ways and verification would fail on honest data. Deterministic encoding is a precondition for any hashing scheme. Third, `.encode()` turns the string into bytes, because SHA-256 hashes bytes, not text — being explicit about encoding avoids surprises. `hexdigest()` gives the familiar 64-character hexadecimal string. Note what is *not* in the payload: `record_hash` itself, since a value cannot contain its own fingerprint.

I chose SHA-256 because it is fast, universally available, and collision-resistant for this purpose: an attacker who edits a record cannot feasibly craft a replacement that produces the same hash. Be clear about what this does and does not prove. The chain makes tampering *detectable* — it does not make the log unwritable. If an attacker can rewrite the whole log from the first record forward, recomputing every hash, the chain verifies. That is why in production you anchor the chain: periodically copy the latest hash somewhere the agent cannot reach (a separate system, an email to finance, a printed report). The chain plus an external anchor is tamper-evidence; the chain alone is tamper-evidence against partial edits, which is still far better than a plain list.

## `AgentPaymentGuard.__init__`

```python
    def __init__(self, agent_id: str,
                 allowed_payees: dict[str, str],
                 per_transaction_limit: float,
                 daily_limit: float,
                 human_approval_threshold: float):
        self.agent_id = agent_id
        self.allowed_payees = dict(allowed_payees)
        self.per_transaction_limit = per_transaction_limit
        self.daily_limit = daily_limit
        self.human_approval_threshold = human_approval_threshold
        self._kill_switch = False
        self._spent_today: dict[date, float] = {}
        self.audit_log: list[AuditRecord] = []
```

Every limit is a required constructor argument — there are no defaults. I did that deliberately: a guard created with a forgotten limit should fail loudly at startup, not silently run with a generous default I picked. Whoever deploys this must state, in writing, what the agent may spend. `allowed_payees` maps payee name to the *verified* bank account identifier, recorded through your vendor-verification process. `dict(allowed_payees)` makes a defensive copy: if the caller later mutates the dictionary they passed in, the guard's allowlist does not change underneath it. The allowlist changes only when a human rebuilds the guard from a newly verified record.

`_kill_switch` and `_spent_today` carry the leading underscore: private state that outside code should not touch directly. `_spent_today` is keyed by `date`, so each day gets its own running total and yesterday's spending never blocks today's — and keeping old days costs almost nothing while making "how much did the agent pay on Tuesday?" answerable. `audit_log` is public on purpose: auditors and monitoring code need to read it. Reading is safe; the hash chain is what protects it from quiet editing.

## The kill switch

```python
    def engage_kill_switch(self) -> None:
        """Stop all agent payments immediately."""
        self._kill_switch = True

    def release_kill_switch(self) -> None:
        self._kill_switch = False

    @property
    def kill_switch_engaged(self) -> bool:
        return self._kill_switch
```

Three tiny methods instead of letting callers flip `guard._kill_switch` directly. The methods give you a place to add logging, alerting, or an authorisation check later without changing call sites, and the `@property` lets monitoring read the state as `guard.kill_switch_engaged` without being able to assign to it — there is no setter, so `guard.kill_switch_engaged = False` raises `AttributeError`. A kill switch a human can engage instantly is non-negotiable for anything that moves money autonomously; when the audit log shows a gap or a strange payee, the first action is stop, then investigate. Releasing it is a separate, deliberate act — it never releases itself on a timer.

## `authorize` — the checkpoint itself

```python
    def authorize(self, payee: str, account: str, amount: float,
                  human_approved_by: Optional[str] = None,
                  today: Optional[date] = None) -> AgentDecision:
        today = today or datetime.now(timezone.utc).date()
        reasons: list[str] = []
        requires_human = False
```

`human_approved_by` records *who* approved, not just that someone did — an anonymous approval is worthless in an audit. `today` is injectable so tests can simulate day boundaries without waiting for midnight; making time an input is a small design choice that pays for itself the first time you test the daily limit. I use UTC (`datetime.now(timezone.utc)`) so the "day" does not shift with server timezone settings; pick a convention, state it, and be consistent.

```python
        if self._kill_switch:
            reasons.append("Kill switch engaged: all agent payments stopped.")
        elif amount <= 0:
            reasons.append("Amount must be positive.")
        elif payee not in self.allowed_payees:
            reasons.append(...)
        elif _normalise_account(account) != _normalise_account(
                self.allowed_payees[payee]):
            reasons.append(...)
        elif amount > self.per_transaction_limit:
            reasons.append(...)
        elif self._spent_today.get(today, 0.0) + amount > self.daily_limit:
            reasons.append(...)
        elif amount > self.human_approval_threshold and not human_approved_by:
            requires_human = True
            reasons.append(...)
```

This `if/elif` chain is the docstring's numbered list, in order, and the order is the security reasoning. Kill switch first: when a human has said stop, nothing else is even evaluated. Then sanity (`amount <= 0` — a negative "payment" is how you would try to *credit* an account or rewind the daily total, so it is refused before any limit arithmetic). Then scoped permissions: is this payee on the allowlist at all? Then payee verification: does the account match the verified record for that payee? Only after identity is established do the limits get checked, because there is no point pricing a payment to the wrong account. The human-approval threshold is last: it is the softest gate, a pause rather than a refusal, so it only applies to payments that passed every hard check.

Using `elif` means the first failure wins and exactly one reason is reported. I chose that over collecting every failure because the reasons are instructions to humans, and the first instruction is the one to act on: if the payee is not allowlisted, telling the operator it *also* exceeds the daily limit is noise. It also avoids leaking information — an attacker probing the guard learns one thing per attempt, not the full state of your limits.

Read the refusal messages as part of the control. "New payees are added by humans through vendor verification, never by the agent." "Bank-detail changes go through callback verification and a freeze — the agent must not pay changed details." When a prompt-injected invoice tells the agent to update an account, this message is what lands in the log and in front of the operator, pointing at the correct procedure. The daily-limit branch uses `.get(today, 0.0)` so a day with no spending yet reads as zero instead of raising `KeyError`, and it checks *before* paying: `already_spent + amount > daily_limit`. The comparison is `>` not `>=`, so spending exactly up to the limit is allowed — limits should mean what they say.

```python
        allowed = not reasons
        if allowed:
            self._spent_today[today] = self._spent_today.get(today, 0.0) + amount
            reasons = ["Within scoped permissions and limits"
                       + (f"; approved by {human_approved_by}."
                          if human_approved_by else ".")]
        self._append_audit(payee, amount, allowed, reasons)
        return AgentDecision(allowed=allowed, reasons=reasons,
                             requires_human_approval=requires_human)
```

`allowed = not reasons` — the payment is allowed exactly when no check objected. There is no separate boolean to get out of sync with the reasons. If allowed, the amount is added to today's total *immediately*, inside `authorize`, not after the bank confirms. That closes a race: two payments authorised in quick succession both count against the daily limit, so the agent cannot split one large payment into parallel small ones that each pass. Approvals get a reason too, naming the approver when there was one, because the audit log must explain good decisions as well as bad ones. Then, unconditionally, `_append_audit` runs. Refused attempts are logged with the same care as allowed ones — a string of refusals is often the first visible sign of an attack or a compromised agent, and a log that only records successes hides exactly what you need to see.

## Appending to and verifying the chain

```python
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
```

`previous` is the last record's hash, or the literal string `"GENESIS"` for the very first record — a fixed, recognisable starting point that verification can check. `sequence` is `len(...) + 1`, so records are numbered 1, 2, 3… with no gaps; a deleted record shows up as a missing number *and* a broken hash link. The timestamp is ISO format in UTC, unambiguous and sortable. `reasons=list(reasons)` copies the list so later mutation of the caller's list cannot rewrite history inside the record. Then the two-step you saw coming: construct the record, compute its hash (which commits to `previous_hash`), store the hash, append. Append-only is a discipline here, not a storage guarantee — no method in this class edits or removes a record, and the chain exposes anyone who does it by hand.

```python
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
```

Verification replays the chain from `"GENESIS"`: each record must point at the hash before it, and each record's stored hash must equal a fresh recomputation from its contents. Either check failing returns `False` immediately. Run this on a schedule and after any incident; a `False` is itself an incident, not a data-quality issue. Note that an empty log verifies as `True` — there is nothing to tamper with yet — which is why you also monitor for *gaps* and unexpected silence, as the tabletop scenario in this toolkit drills.

## Account normalisation

```python
def _normalise_account(account: str) -> str:
    return "".join(account.split()).upper()
```

IBANs are written with spaces for humans (`GB29 NWBK 6016 …`) and without for machines. `"".join(account.split())` removes *all* whitespace (split on any whitespace, join with nothing), and `.upper()` folds case. Both the presented account and the verified record go through this before comparison, so formatting differences never cause a false refusal — and, more importantly, formatting can never be used to sneak a different account past an exact-match check. Normalise, then compare exactly: that pairing is the safe pattern. Fuzzy matching on bank accounts would be a vulnerability, not a convenience.

## Try it

```python
from esnak_payment_fraud.agent_guardrails import AgentPaymentGuard

guard = AgentPaymentGuard(
    agent_id="ap-agent-1",
    allowed_payees={"Acme Supplies": "GB29 NWBK 6016 1331 9268 19"},
    per_transaction_limit=5_000,
    daily_limit=20_000,
    human_approval_threshold=2_500,
)

print(guard.authorize("Acme Supplies", "GB29NWBK60161331926819", 1_200))
# AgentDecision(allowed=True, reasons=['Within scoped permissions and limits.'], ...)

print(guard.authorize("Acme Supplies", "GB00FAKE", 1_200))
# AgentDecision(allowed=False, reasons=["Account for 'Acme Supplies' does not
# match the verified record. ..."], ...)

print(guard.verify_audit_chain(), len(guard.audit_log))  # True 2
```

Notice the first call passes the account without spaces and still matches — that is `_normalise_account` doing its job. Then try: a payment of 3,000 without `human_approved_by` (refused, `requires_human_approval=True`), the same with `human_approved_by="j.osei"` (allowed, and the log names the approver), a payee who is not on the list, and finally engage the kill switch and watch even a perfect payment get refused. Edit one amount inside `guard.audit_log` by hand and run `verify_audit_chain()` again — it returns `False`. That moment is the whole point of the chain.

## What to change for your organisation

- **Source the allowlist from vendor verification, never from invoices.** `allowed_payees` must come from your verified vendor master, built through callback verification. If the agent or an invoice can influence this dictionary, every other control is theatre.
- **Set limits from real payment patterns.** Per-transaction and daily caps slightly above the agent's legitimate workload, and a human-approval threshold below the amount that would hurt. Review refusal logs monthly and adjust deliberately, not reactively.
- **Persist and anchor the audit log.** This module keeps the log in memory for clarity. In production, append each record to durable, append-only storage, and copy the latest `record_hash` to a system the agent cannot reach on a schedule. Verify the chain on a timer and alert on `False` or on silence.
- **Put the kill switch where a human can reach it.** Wire `engage_kill_switch()` to an operations console or a chat command with its own authorisation, and drill it. A kill switch nobody has tested is a hope, not a control.
- **Authenticate the approver.** `human_approved_by` is a string here; in production it should come from your identity system after real authentication, and the approver must never be the person (or agent) who requested the payment.
- **Decide your day boundary.** The daily limit resets on the UTC date. If your finance day is local, pass `today` explicitly in your local date — consistently, everywhere.

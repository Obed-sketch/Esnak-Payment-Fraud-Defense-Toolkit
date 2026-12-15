# vendor_verification.py — Line by Line: Making Bank-Detail Changes Hard to Do Wrong

I wrote this module for one specific, expensive pattern from the Eftsure Cyber Brief for CFOs (Nov–Dec 2026): in Ontario, fraudsters inserted themselves into a supplier email thread, asked for payments to go to a new bank account, and staff made the change — payments flowed to the fraudster for almost two months, about C$36k, and the business still owed the real supplier in full. Nothing about that attack requires malware; it requires a plausible email and a process that lets one person act on it. This module encodes the process that stops it, as a state machine whose rules are enforced in code rather than described in a policy document nobody re-reads under pressure.

If you take one idea from this file, take this: a bank-detail change is not an edit, it is a *ceremony* — callback to a known number, two distinct approvers, a freeze period, and an audit trail. Each step exists because a real fraud walked through the gap where that step was missing.

## 1. The module docstring — the attack and the answer

```python
"""Vendor bank-detail change workflow.

The Ontario case in the Eftsure brief is the pattern: fraudsters insert
themselves into a supplier email thread, ask for payments to go to a new
bank account, and staff make the change. ...
This module makes that change hard to do wrong. A bank-detail change is a
state machine:

    requested -> callback_verified -> dual_approved -> freeze -> active
"""
```

I open with the case, not the code, because the state machine only makes sense once you see the attack it blocks. Thread hijacking works because everything in the thread looks legitimate — real invoice numbers, real names, real history — except the one thing that matters: the bank account. Any control that trusts the thread (replying to confirm, calling a number in the signature) confirms with the fraudster. Hence the rules listed in the docstring, each of which maps to a check you will see enforced below:

- The callback goes to a number **already on file**, never a number in the requesting email. This is the single control that defeats thread hijack, because the fraudster controls the thread but not the vendor record created before the attack.
- **Two distinct approvers**, and the requester cannot approve. One deceived or compromised person must not be enough to redirect money.
- A **freeze period** after approval, before activation. Fraud needs speed — the money must move before anyone notices. A freeze removes the urgency advantage and gives the real supplier time to ask where their payment is.
- An **audit log** of every transition. When something goes wrong, you need to reconstruct who did what, and when — for the bank, for insurers, and for your own review.

The docstring example walks the full happy path and ends with the telling comment: `wf.activate(change.id)  # raises until the freeze expires`. The freeze is not advisory. The code refuses.

## 2. Imports

```python
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional
```

`itertools` provides the ID counter. `datetime`, `timedelta`, and `timezone` handle timestamps and the freeze duration — note `timezone` is imported explicitly, because I work in timezone-aware UTC everywhere in this module; naive datetimes are a recurring source of "the freeze expired early/late" bugs when servers, staff, and vendors sit in different time zones. `Enum` defines the states. `dataclass` and `field` define the records. Standard library only, as throughout the toolkit: this workflow should embed in whatever system you already run, without a dependency negotiation.

## 3. `ChangeState` — the states, as an Enum

```python
class ChangeState(Enum):
    REQUESTED = "requested"
    CALLBACK_VERIFIED = "callback_verified"
    DUAL_APPROVED = "dual_approved"   # freeze period running
    ACTIVE = "active"
    REJECTED = "rejected"
```

An `Enum` gives me a closed set of named states. A change can be in exactly one of these five states — never `"aproved"`, never `"done"`, never a typo that silently bypasses a check. Compare this with `email_auth.py`, where I used plain strings for pass/warn/fail: there, a wrong string only garbles a report; here, a wrong state could move money, so I pay for strictness. That is the judgement to learn — match the rigour of the type to the cost of being wrong.

Each member's value is the human-readable string used in error messages and logs (`change.state.value`). The comment on `DUAL_APPROVED` records a design decision: there is no separate `FREEZE` state. Once dual approval completes, the freeze is *running*, and the change sits in `DUAL_APPROVED` with a `freeze_until` timestamp until activation. I could have added a `FROZEN` state, but it would carry no extra information — "dual approved and freeze not yet expired" is fully described by the state plus the timestamp — and every extra state is extra transitions to guard. Keep state machines as small as the truth allows.

`REJECTED` is a terminal state reachable from anywhere except `ACTIVE`. Rejection must always be easy; it is the safe direction. Activation, by contrast, is reachable from exactly one state. Notice the asymmetry, because it is the security posture of the whole module: moving toward money movement is hard and gated; stopping is always available.

## 4. `WorkflowError` — one exception for rule violations

```python
class WorkflowError(Exception):
    """Raised when a transition breaks a workflow rule."""
```

Every rule violation in this module raises this one exception type, with a message that explains the rule in plain language. Callers catch `WorkflowError` and show the message to the operator — no parsing error codes, no guessing. I deliberately do *not* return `False` or `None` on violation: a refused bank-detail change must be impossible to ignore. An exception forces the calling code to deal with the refusal; a return value can be silently dropped by a tired developer, and in this domain a dropped refusal becomes a fraudulent payment. Fail loudly where money moves.

## 5. `CALLBACK_CHECKLIST` — the human procedure, as data

```python
CALLBACK_CHECKLIST = [
    "Call the phone number already on file for this vendor — never a number "
    "from the email requesting the change.",
    "Ask for the accounts/payments contact by name; do not accept whoever "
    "answers as proof.",
    "Confirm the old bank details (last 4 digits) before discussing new ones.",
    "Read back the new account details and have them confirm digit by digit.",
    "Ask why the account is changing and whether they sent the request.",
    "Record who you spoke to, the number called, and the date/time.",
    "If anything does not match, stop and escalate — do not 'fix' details "
    "from the email.",
]
```

This list is not executed; it is *rendered* — by training material, a UI, or a printed card by the phone. I keep it in the same file as the enforcing code so the procedure humans follow and the rules the code checks can never drift apart. When the checklist changes, it changes in the one place both audiences read. That is the "single source of truth" principle applied to a human process.

Read the steps as attack countermeasures. Step 1 defeats thread hijack. Step 2 defeats a fraudster who answers a diverted line — you ask for a named person. Step 3 confirms you are talking to someone who knows the *current* details before you reveal the proposed ones; a fraudster who only knows the new account fails here. Step 4 catches transcription errors and forces the vendor to own the new digits. Step 5 is the simplest and most skipped: ask whether they sent the request. In the Ontario pattern, that one question to the real supplier ends the fraud. Step 7 forbids the most human failure of all — "fixing" a mismatch using details from the fraudulent email, which converts a detected fraud into a completed one.

## 6. `AuditEntry` and `BankDetailChange` — the records

```python
@dataclass
class AuditEntry:
    timestamp: datetime
    change_id: str
    event: str
    actor: str
    detail: str
```

Every transition appends one of these: when, which change, what happened, who did it, and a human-readable detail. Five fields, no cleverness. An audit log's job is to be complete and boring; the moment it tries to be smart, it starts omitting the entry you will need. Note `actor` is recorded even for system events (`"system"` on activation), so there is never a blank where accountability should be.

```python
@dataclass
class BankDetailChange:
    id: str
    vendor_name: str
    new_account: str
    requested_by: str
    known_phone: str
    state: ChangeState = ChangeState.REQUESTED
    callback_number: Optional[str] = None
    callback_contact: Optional[str] = None
    callback_verified_by: Optional[str] = None
    approvers: list[str] = field(default_factory=list)
    freeze_until: Optional[datetime] = None
    created_at: Optional[datetime] = None
```

The first five fields are required and have no defaults: a change cannot exist without an identity, a vendor, the proposed account, a requester, and — critically — `known_phone`, the number on file captured at request time. Capturing it on the change record, rather than looking it up later, freezes the reference value: if someone edits the vendor record mid-workflow (exactly what a fraudster with partial access would try), the callback is still checked against the number that was on file when the change was opened.

Everything after that starts empty and fills in as the ceremony proceeds: callback details, the approvers list, the freeze deadline, the creation time. The dataclass field order enforces this reading — required facts first, accumulated evidence after. `field(default_factory=list)` gives each change its own approvers list; a shared mutable default would let approvals leak between changes, which in this module would be a security bug, not just a Python bug. `Optional[...]` with `None` defaults makes "not yet recorded" explicit and checkable, rather than using empty strings that could be mistaken for real values.

One thing I do *not* store: the old bank details. The workflow's job is to govern the change; the accounting system owns the account data. Keeping the old details out also means this record, if leaked, reveals less. Store what the control needs, no more.

## 7. `_now` — one clock

```python
def _now() -> datetime:
    return datetime.now(timezone.utc)
```

A two-line helper with an outsized purpose. Every timestamp in the module comes from here, always timezone-aware UTC. If I ever need to change the clock source, I change one line. More importantly, every workflow method also accepts an optional `when` parameter that overrides this — which is how tests simulate the freeze expiring without waiting three days, and how an importing system can replay historical events. Injecting time, like injecting a resolver in the other modules, is what makes time-dependent security logic testable. Code that calls `datetime.now()` deep inside itself can only be tested by waiting; code that accepts `when` can be tested instantly and exhaustively.

## 8. `VendorChangeWorkflow.__init__` — configuration with a floor

```python
class VendorChangeWorkflow:
    """State machine for vendor bank-detail changes with an audit log."""

    def __init__(self, freeze_days: int = 3, required_approvers: int = 2):
        if required_approvers < 2:
            raise ValueError("Dual approval means at least 2 approvers.")
        self.freeze_period = timedelta(days=freeze_days)
        self.required_approvers = required_approvers
        self._changes: dict[str, BankDetailChange] = {}
        self._ids = itertools.count(1)
        self.audit_log: list[AuditEntry] = []
```

Two knobs: freeze length (default 3 days) and required approvers (default 2). You may tighten both — a 7-day freeze, 3 approvers for large vendors — but the constructor *refuses* fewer than 2 approvers with a `ValueError`. That guard is a values statement in code: dual approval is not a preference to configure away in a moment of convenience; it is the control. If an organisation truly wants single approval, they must edit the source and own that decision visibly, not flip a parameter. Security defaults should be hard to weaken by accident.

`freeze_period` is stored as a `timedelta`, not a day count, so later arithmetic (`when + self.freeze_period`) is direct and unit-safe. `_changes` is the in-memory store keyed by change ID; the underscore marks it private — callers go through the workflow methods, which enforce the rules, rather than reaching in and mutating state. `itertools.count(1)` is an endless counter for IDs; `next(self._ids)` yields 1, 2, 3, … without me managing an integer by hand. `audit_log` is public on purpose: reading the log is legitimate and encouraged; only mutation is funnelled through the methods.

A scope note: storage is in-memory. Restart the process and the changes are gone. That is right for a reference implementation and for embedding the state machine inside a larger system that persists records itself. If you deploy this standalone, persist `_changes` and `audit_log` to a database — and make the audit log append-only at the storage layer, so history cannot be rewritten after the fact.

## 9. Internal helpers: `_get` and `_log`

```python
    def _get(self, change_id: str) -> BankDetailChange:
        try:
            return self._changes[change_id]
        except KeyError:
            raise WorkflowError(f"Unknown change id: {change_id}") from None

    def _log(self, change, event, actor, detail, when) -> None:
        self.audit_log.append(AuditEntry(when, change.id, event, actor, detail))
```

`_get` converts a missing ID from a raw `KeyError` into a `WorkflowError` with a clear message, so callers handle one exception type for every workflow problem. The `from None` suppresses the chained traceback — the operator needs "unknown change id," not Python internals. Every public method starts by resolving the change through `_get`, so this behaviour is uniform.

`_log` is the single funnel for audit entries. Because every transition logs through here, no transition can forget to log, and the entry shape can never vary. When you build audited workflows, make logging structurally unavoidable like this, rather than a step each developer must remember.

## 10. `request_change` — opening the ceremony

```python
    def request_change(self, vendor_name: str, new_account: str,
                       requested_by: str, known_phone: str,
                       when: Optional[datetime] = None) -> BankDetailChange:
        when = when or _now()
        change = BankDetailChange(
            id=f"CHG-{next(self._ids):04d}",
            vendor_name=vendor_name,
            new_account=new_account,
            requested_by=requested_by,
            known_phone=known_phone,
            created_at=when,
        )
        self._changes[change.id] = change
        self._log(change, "requested", requested_by,
                  f"Bank-detail change requested for {vendor_name}.", when)
        return change
```

`when = when or _now()` is the time-injection idiom used by every method: use the supplied time, else the real clock. The ID format `CHG-0001` — `next(self._ids)` zero-padded to four digits by `:04d` — is human-friendly for quoting in emails and tickets while remaining unique and sortable. The docstring carries the operational warning: `known_phone` must come from vendor records on file, not from the requesting message. The code cannot verify where the caller got the number; the docstring, the checklist, and training carry that part. Honest tooling states what it cannot enforce.

Note what `request_change` does *not* do: it does not validate the account format, check the vendor exists, or notify anyone. It opens the record and logs it. Validation of account structure (IBAN checksums, routing-number formats) belongs to the integrating system, which knows its countries and banks. This module governs *process*; it does not pretend to know your banking formats. In production, though, I would add one thing here: an immediate notification to the vendor's known contact and to finance leadership that a change was requested. Early visibility is cheap fraud detection.

## 11. `record_callback` — the control that stops thread hijack

```python
    def record_callback(self, change_id, called_number, spoke_with,
                        verified_by, when=None) -> BankDetailChange:
        when = when or _now()
        change = self._get(change_id)
        if change.state is not ChangeState.REQUESTED:
            raise WorkflowError(
                f"Callback can only be recorded from 'requested' "
                f"(current: {change.state.value}).")
```

First guard: state. A callback can only be recorded once, from `REQUESTED`. This prevents re-verifying a change that has already moved on — or quietly replacing callback evidence after approval. I compare Enum members with `is` / `is not`, which is the correct, idiomatic comparison for enums: members are singletons, so identity *is* equality, and `is not` reads as the state check it is.

```python
        if _normalise_phone(called_number) != _normalise_phone(change.known_phone):
            self._log(change, "callback_rejected", verified_by,
                      f"Callback number {called_number} does not match the "
                      f"number on file.", when)
            raise WorkflowError(
                "Callback number does not match the vendor number on file. "
                "Never call a number supplied in the change request.")
```

This is the heart of the module. The number actually called must match the number on file captured at request time. If a well-meaning clerk calls the number from the fraudulent email signature, the workflow refuses to record it as verification — the exact moment the Ontario fraud would have been stopped.

Two details deserve attention. First, I *log the rejection before raising*. A failed callback attempt is evidence: either a training gap or an active attack being walked through your process. Auditing only successes blinds you to probing. Log the attempts, especially the refused ones. Second, the error message teaches: it does not just say "mismatch," it says *why* and what never to do. Error messages in security workflows are training delivered at the exact moment of the mistake; write them like it.

```python
        if verified_by == change.requested_by:
            raise WorkflowError(
                "The requester cannot verify their own change (separation "
                "of duties).")
        change.callback_number = called_number
        change.callback_contact = spoke_with
        change.callback_verified_by = verified_by
        change.state = ChangeState.CALLBACK_VERIFIED
        self._log(change, "callback_verified", verified_by,
                  f"Called {called_number}, spoke with {spoke_with}.", when)
        return change
```

Separation of duties: the person who requested the change cannot be the person who verifies it. Without this, one deceived employee could carry a fraudulent change through both steps, and the ceremony collapses to a single point of failure. The same principle reappears in approval.

Only after both guards pass do I mutate: record who was called, who they spoke with, who verified, advance the state, log, and return the change. The ordering pattern — validate everything, then mutate, then log — repeats in every method. It guarantees a refused transition leaves the change exactly as it was, with no half-applied evidence. Learn this ordering; partial mutation on failure is how state machines get corrupted.

## 12. `approve` — dual approval and the start of the freeze

```python
    def approve(self, change_id, approver, when=None) -> BankDetailChange:
        when = when or _now()
        change = self._get(change_id)
        if change.state not in (ChangeState.CALLBACK_VERIFIED,
                                ChangeState.DUAL_APPROVED):
            raise WorkflowError(
                f"Approvals require a verified callback first "
                f"(current: {change.state.value}).")
```

Approvals are accepted only after a verified callback — sequence is enforced, so nobody can pre-approve a change and have the callback rubber-stamped later. `DUAL_APPROVED` is also an acceptable state here, which allows approvers beyond the required number (if you configured three, the third approval arrives while the state already reads dual-approved after the second). The state name means "the approval threshold has been met," not "no more approvals may be recorded."

```python
        if approver == change.requested_by:
            raise WorkflowError("The requester cannot approve their own change.")
        if approver in change.approvers:
            raise WorkflowError(f"{approver} has already approved; a second, "
                                "distinct approver is required.")
        change.approvers.append(approver)
        self._log(change, "approved", approver,
                  f"Approval {len(change.approvers)}/{self.required_approvers}.",
                  when)
```

Two distinctness rules: the requester never approves, and nobody approves twice. "Two approvals" must mean two *people*, because the control's value is two independent judgements; the same person clicking twice is one judgement with extra steps. The log detail records progress as `1/2`, `2/2`, so the audit trail shows the threshold being approached and met.

```python
        if len(change.approvers) >= self.required_approvers:
            change.state = ChangeState.DUAL_APPROVED
            change.freeze_until = when + self.freeze_period
            self._log(change, "freeze_started", approver,
                      f"Freeze until {change.freeze_until.isoformat()}; "
                      "payments keep going to the old account until then.",
                      when)
        return change
```

The final approval starts the freeze: `freeze_until` is set to now plus the freeze period, and the log states the operational consequence — payments keep going to the *old* account until then. That sentence matters. A freeze that also froze payments to the real supplier would create pressure to bypass it; a freeze that merely delays the *change* while business continues normally is sustainable, and sustainability is what makes controls survive contact with a busy finance team. The fraudster's redirected payments are delayed; the supplier's legitimate payments are not. Time pressure now works for the defender: every day of freeze is a day the real supplier can notice something, and the fraudster cannot accelerate.

One subtlety: if extra approvals arrive after the threshold, this block runs again and resets `freeze_until` from the later approval. In practice that only extends the freeze — the safe direction — but if you want the freeze anchored strictly to the moment the threshold was first met, guard the block with a check that `freeze_until` is still `None`. I leave the behaviour as-is because erring toward a longer freeze errs toward safety; know that it is there.

## 13. `activate` — refused until the freeze expires

```python
    def activate(self, change_id, when=None) -> BankDetailChange:
        when = when or _now()
        change = self._get(change_id)
        if change.state is not ChangeState.DUAL_APPROVED:
            raise WorkflowError(
                f"Cannot activate from '{change.state.value}'; callback and "
                "dual approval must complete first.")
        if change.freeze_until and when < change.freeze_until:
            raise WorkflowError(
                f"Freeze period still running until "
                f"{change.freeze_until.isoformat()}. The freeze exists so a "
                "fraudulent change can be caught before money moves.")
        change.state = ChangeState.ACTIVE
        self._log(change, "activated", "system",
                  f"New bank details active for {change.vendor_name}.", when)
        return change
```

Activation demands both conditions: the state must be `DUAL_APPROVED` (which proves callback and dual approval happened, in order), and the current time must be at or past `freeze_until`. There is no override parameter, no `force=True`. I omitted an emergency bypass deliberately: every bypass becomes the path of least resistance, and fraudsters manufacture emergencies ("the supplier will halt shipment today") precisely to trigger them. If a genuine emergency needs faster activation, that should be a visible, exceptional act outside this workflow, owned by named leadership — not a flag in the API.

The freeze error message again teaches while it refuses, naming the exact expiry and the reason the freeze exists. The activation log entry's actor is `"system"`, because activation is a time-based transition, not a human decision — the humans decided at approval; the clock decides now. In a deployed system, a scheduled job would call `activate` for changes whose freeze has expired, and this log line is how you prove when each change went live.

## 14. `reject` and `get`

```python
    def reject(self, change_id, actor, reason, when=None) -> BankDetailChange:
        when = when or _now()
        change = self._get(change_id)
        if change.state is ChangeState.ACTIVE:
            raise WorkflowError("An active change cannot be rejected; open a "
                                "new change to revert it.")
        change.state = ChangeState.REJECTED
        self._log(change, "rejected", actor, reason, when)
        return change

    def get(self, change_id: str) -> BankDetailChange:
        return self._get(change_id)
```

Rejection is allowed from every state except `ACTIVE`, and it requires a reason, which goes straight into the audit log. The `ACTIVE` guard encodes an accounting truth: once new details are live and payments may have flowed, you cannot pretend the change never happened by rejecting it. Reverting means opening a *new* change back to the old details, through the same ceremony, leaving both records in history. Financial systems must never rewrite the past; they append corrections. This guard enforces that principle.

`get` is the public read accessor, delegating to `_get` so unknown IDs raise the same clean `WorkflowError` everywhere. Callers can inspect a change without touching the private store.

## 15. `_normalise_phone` — comparing numbers fairly

```python
def _normalise_phone(number: str) -> str:
    """Digits only, so formatting differences do not break the match."""
    return "".join(ch for ch in number if ch.isdigit())
```

`+1 (555) 010-0` and `15550100` are the same number wearing different formatting. Stripping everything except digits before comparison means the callback check judges the *number*, not the punctuation. Without this, staff would hit false rejections, learn to distrust the control, and start working around it — and a control people work around is worse than none, because it provides the appearance of safety. Friction in the wrong place kills security processes; this three-line helper removes exactly that friction while keeping the substance of the check.

Know its limits: it does not handle country-code variations (`5550100` vs `15550100` will not match), extensions, or vanity numbers. Store `known_phone` in a consistent international format in your vendor records, and the simple normalisation is sufficient. If your vendors span many countries, normalise to E.164 format at record-creation time rather than complicating this comparison.

## 16. How the pieces fit together

A change is born `REQUESTED` with the on-file phone number frozen onto the record. `record_callback` — by someone other than the requester, to that exact number — moves it to `CALLBACK_VERIFIED`. Two distinct non-requester approvals move it to `DUAL_APPROVED` and start the freeze clock. Only after the freeze expires can `activate` move it to `ACTIVE`. At any point before activation, anyone can `reject` with a reason. Every step, including refused attempts, lands in the audit log.

Map it back to Ontario: the fraudulent email arrives, a clerk opens a change request, and then the ceremony does its work. The callback must go to the supplier's real number, where the real accounts desk says they sent no such request. Even if that call were somehow faked, two further people must approve, and even then three days must pass with payments still flowing to the real supplier — who therefore has no reason to stay silent, and every reason to ask questions. The attack needed speed and a single point of failure; the workflow denies it both.

## Try it

```python
from datetime import datetime, timedelta, timezone
from esnak_payment_fraud.vendor_verification import (
    VendorChangeWorkflow, CALLBACK_CHECKLIST, WorkflowError)

for step in CALLBACK_CHECKLIST:
    print("-", step)

wf = VendorChangeWorkflow(freeze_days=3)
change = wf.request_change("Acme Supplies", "GB29 NWBK 6016 1331 9268 19",
                           requested_by="ap.clerk",
                           known_phone="+1-555-0100")

# This raises WorkflowError — the number is not the one on file:
try:
    wf.record_callback(change.id, called_number="+1-555-0199",
                       spoke_with="whoever answered", verified_by="ap.lead")
except WorkflowError as e:
    print("Refused:", e)

wf.record_callback(change.id, called_number="+1 (555) 0100",
                   spoke_with="Acme accounts desk", verified_by="ap.lead")
wf.approve(change.id, approver="finance.mgr")
wf.approve(change.id, approver="controller")

# Too early — the freeze is running:
try:
    wf.activate(change.id)
except WorkflowError as e:
    print("Refused:", e)

# Four days later, activation succeeds:
later = datetime.now(timezone.utc) + timedelta(days=4)
wf.activate(change.id, when=later)
print(change.state)                     # ChangeState.ACTIVE
for entry in wf.audit_log:
    print(entry.timestamp, entry.event, entry.actor, entry.detail)
```

## What to change for your organisation

- **Set the freeze to match your payment cycle.** Three days is a floor. If you pay suppliers weekly, a freeze shorter than your cycle still lets one fraudulent payment out; consider 5–7 days for high-value vendors. The freeze only delays the *change*, not payments to the old account, so a longer freeze costs little.
- **Persist the store and make the audit log append-only.** Back `_changes` and `audit_log` with a database, and deny updates/deletes on the log at the storage layer. An audit trail an attacker (or an embarrassed insider) can edit is decoration.
- **Notify on request, not just on activation.** Email the vendor's known contact and your finance lead the moment a change is requested. The real supplier saying "we never asked for this" on day zero is the cheapest detection you will ever buy.
- **Bind identities to your real directory.** `requested_by`, `verified_by`, and `approver` are strings here. In production, pass authenticated user IDs from your identity provider so separation-of-duties checks compare people, not spellings — and so one person with two accounts cannot approve twice.
- **Validate the account itself.** Add IBAN checksum or routing-number validation for your countries in the integrating system, and consider an account-name verification service where your bank offers one. Process controls plus format controls catch different failures.
- **Never add a force/override flag.** If leadership wants an emergency path, make it a separate, loudly logged procedure with named executive ownership. The day an override exists is the day a fraudster starts manufacturing emergencies.

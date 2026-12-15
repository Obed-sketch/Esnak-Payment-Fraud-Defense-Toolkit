"""Vendor bank-detail change workflow.

The Ontario case in the Eftsure brief is the pattern: fraudsters insert
themselves into a supplier email thread, ask for payments to go to a new
bank account, and staff make the change. Payments flow to the fraudster for
almost two months — and the business still owes the real supplier in full.

This module makes that change hard to do wrong. A bank-detail change is a
state machine:

    requested -> callback_verified -> dual_approved -> freeze -> active

Rules enforced in code, not just in a policy document:
- The callback must be to a number already on file (never a number in the
  requesting email).
- Two distinct approvers are required; the requester cannot approve.
- After approval the change sits in a freeze period before it goes active,
  so a fraudster cannot rush it through before anyone notices.
- Every transition is written to an audit log.

Example:
    >>> wf = VendorChangeWorkflow(freeze_days=3)
    >>> change = wf.request_change("Acme Supplies", "GB29 NWBK ...",
    ...                            requested_by="ap.clerk",
    ...                            known_phone="+1-555-0100")
    >>> wf.record_callback(change.id, called_number="+1-555-0100",
    ...                    spoke_with="Acme accounts desk", verified_by="ap.lead")
    >>> wf.approve(change.id, approver="finance.mgr")
    >>> wf.approve(change.id, approver="controller")
    >>> wf.activate(change.id)   # raises until the freeze expires
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Optional


class ChangeState(Enum):
    REQUESTED = "requested"
    CALLBACK_VERIFIED = "callback_verified"
    DUAL_APPROVED = "dual_approved"   # freeze period running
    ACTIVE = "active"
    REJECTED = "rejected"


class WorkflowError(Exception):
    """Raised when a transition breaks a workflow rule."""


# The callback checklist, as data, so training material and UIs can render
# exactly the same steps the workflow enforces.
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


@dataclass
class AuditEntry:
    timestamp: datetime
    change_id: str
    event: str
    actor: str
    detail: str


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


def _now() -> datetime:
    return datetime.now(timezone.utc)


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

    # -- internal ---------------------------------------------------------
    def _get(self, change_id: str) -> BankDetailChange:
        try:
            return self._changes[change_id]
        except KeyError:
            raise WorkflowError(f"Unknown change id: {change_id}") from None

    def _log(self, change: BankDetailChange, event: str, actor: str,
             detail: str, when: datetime) -> None:
        self.audit_log.append(AuditEntry(when, change.id, event, actor, detail))

    # -- workflow ---------------------------------------------------------
    def request_change(self, vendor_name: str, new_account: str,
                       requested_by: str, known_phone: str,
                       when: Optional[datetime] = None) -> BankDetailChange:
        """Open a change request. ``known_phone`` must come from vendor
        records on file, not from the requesting message."""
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

    def record_callback(self, change_id: str, called_number: str,
                        spoke_with: str, verified_by: str,
                        when: Optional[datetime] = None) -> BankDetailChange:
        """Record the out-of-band callback. The number called must match the
        number on file — this is the control that stops thread-hijack BEC."""
        when = when or _now()
        change = self._get(change_id)
        if change.state is not ChangeState.REQUESTED:
            raise WorkflowError(
                f"Callback can only be recorded from 'requested' "
                f"(current: {change.state.value}).")
        if _normalise_phone(called_number) != _normalise_phone(change.known_phone):
            self._log(change, "callback_rejected", verified_by,
                      f"Callback number {called_number} does not match the "
                      f"number on file.", when)
            raise WorkflowError(
                "Callback number does not match the vendor number on file. "
                "Never call a number supplied in the change request.")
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

    def approve(self, change_id: str, approver: str,
                when: Optional[datetime] = None) -> BankDetailChange:
        """Add an approval. Needs ``required_approvers`` distinct people,
        none of them the requester. The final approval starts the freeze."""
        when = when or _now()
        change = self._get(change_id)
        if change.state not in (ChangeState.CALLBACK_VERIFIED,
                                ChangeState.DUAL_APPROVED):
            raise WorkflowError(
                f"Approvals require a verified callback first "
                f"(current: {change.state.value}).")
        if approver == change.requested_by:
            raise WorkflowError("The requester cannot approve their own change.")
        if approver in change.approvers:
            raise WorkflowError(f"{approver} has already approved; a second, "
                                "distinct approver is required.")
        change.approvers.append(approver)
        self._log(change, "approved", approver,
                  f"Approval {len(change.approvers)}/{self.required_approvers}.",
                  when)
        if len(change.approvers) >= self.required_approvers:
            change.state = ChangeState.DUAL_APPROVED
            change.freeze_until = when + self.freeze_period
            self._log(change, "freeze_started", approver,
                      f"Freeze until {change.freeze_until.isoformat()}; "
                      "payments keep going to the old account until then.",
                      when)
        return change

    def activate(self, change_id: str,
                 when: Optional[datetime] = None) -> BankDetailChange:
        """Make the new bank details active. Refused before the freeze
        expires or without full dual approval."""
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

    def reject(self, change_id: str, actor: str, reason: str,
               when: Optional[datetime] = None) -> BankDetailChange:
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


def _normalise_phone(number: str) -> str:
    """Digits only, so formatting differences do not break the match."""
    return "".join(ch for ch in number if ch.isdigit())

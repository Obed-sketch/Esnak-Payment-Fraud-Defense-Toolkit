"""Invoice email red-flag analyzer.

Fake city-planning invoices, hijacked supplier threads, "urgent wire"
requests — the tells are usually in the message itself. This module scores
an invoice email (headers + body text) for the classic payment-fraud
red flags and explains each one, so staff learn what to look for and a
mail gateway or ticketing system can route risky invoices for review.

It is a triage aid, not a verdict: a high score means "verify out of band
before paying", never "this is certainly fraud".

Example:
    >>> result = analyze_invoice(headers, body,
    ...                          expected_domain="acme-supplies.com")
    >>> print(result.score, result.verdict)
    >>> for flag in result.flags: print(flag.explanation)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from email.utils import parseaddr
from typing import Optional

URGENCY_PHRASES = (
    "urgent", "immediately", "as soon as possible", "asap", "today only",
    "within 24 hours", "final notice", "account will be suspended",
    "legal action", "do not delay", "time sensitive", "time-sensitive",
    "keep this confidential", "do not tell", "don't tell",
)

BANK_CHANGE_PHRASES = (
    "new bank account", "updated bank details", "changed our bank",
    "new account details", "remit to the following account",
    "wire to", "wire transfer", "banking details have changed",
    "use the account below", "disregard the previous account",
    "previous account is closed", "audit of our accounts",
)

GENERIC_GREETINGS = (
    "dear customer", "dear client", "dear sir", "dear madam",
    "dear sir/madam", "valued customer", "dear accounts payable",
    "hello dear",
)

FREE_MAIL_DOMAINS = frozenset({
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "icloud.com", "mail.com", "gmx.com", "yandex.com",
})


@dataclass
class RedFlag:
    name: str
    weight: int
    explanation: str


@dataclass
class InvoiceAnalysis:
    score: int = 0                       # 0 (clean) .. 100 (many flags)
    flags: list[RedFlag] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "HIGH RISK — do not pay; verify out of band first."
        if self.score >= 30:
            return "SUSPICIOUS — verify sender and bank details before paying."
        if self.score > 0:
            return "LOW — minor flags; normal checks apply."
        return "CLEAN — no red flags found; normal checks still apply."

    def summary(self) -> str:
        lines = [f"Invoice risk score: {self.score}/100 — {self.verdict}"]
        for flag in self.flags:
            lines.append(f"  [+{flag.weight}] {flag.name}: {flag.explanation}")
        return "\n".join(lines)


def _domain_of(address: str) -> str:
    _name, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[-1].strip().lower().strip(">").rstrip(".")


def _similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()


def analyze_invoice(headers: dict[str, str], body: str,
                    expected_domain: Optional[str] = None,
                    expected_invoice_prefix: Optional[str] = None
                    ) -> InvoiceAnalysis:
    """Score an invoice email for payment-fraud red flags.

    ``headers`` keys are case-insensitive ("From", "Reply-To", "Subject").
    ``expected_domain`` is the supplier domain you normally receive
    invoices from; ``expected_invoice_prefix`` e.g. "INV-" if the supplier
    numbers invoices that way.
    """
    lower_headers = {k.lower(): v for k, v in headers.items()}
    body_lower = (body or "").lower()
    subject_lower = lower_headers.get("subject", "").lower()
    text = subject_lower + "\n" + body_lower
    result = InvoiceAnalysis()

    def flag(name: str, weight: int, explanation: str) -> None:
        result.flags.append(RedFlag(name, weight, explanation))
        result.score = min(100, result.score + weight)

    sender_domain = _domain_of(lower_headers.get("from", ""))
    reply_domain = _domain_of(lower_headers.get("reply-to", ""))

    # Sender domain vs the supplier you expect.
    if expected_domain:
        expected = expected_domain.lower().removeprefix("www.")
        if sender_domain and sender_domain != expected:
            if _similar(sender_domain, expected) > 0.75 or \
                    expected.split(".")[0] in sender_domain:
                flag("lookalike-sender", 35,
                     f"Sender domain '{sender_domain}' looks like the "
                     f"expected '{expected}' but is not it — classic "
                     "lookalike-domain fraud.")
            else:
                flag("unexpected-sender-domain", 20,
                     f"Sender domain '{sender_domain}' is not the expected "
                     f"supplier domain '{expected}'.")
    if sender_domain in FREE_MAIL_DOMAINS:
        flag("free-mail-sender", 20,
             f"Invoice sent from a free-mail domain ({sender_domain}); "
             "legitimate suppliers invoice from their own domain.")

    # Reply-To quietly diverting the conversation.
    if reply_domain and sender_domain and reply_domain != sender_domain:
        flag("reply-to-mismatch", 25,
             f"Reply-To domain '{reply_domain}' differs from sender domain "
             f"'{sender_domain}' — replies (and your verification "
             "questions) would go to someone else.")

    # Authentication results, when the receiving server stamped them.
    auth = lower_headers.get("authentication-results", "").lower()
    if auth:
        if "dmarc=fail" in auth or "spf=fail" in auth or "dkim=fail" in auth:
            flag("auth-failure", 30,
                 "Authentication-Results shows SPF/DKIM/DMARC failure — "
                 "the message is not verifiably from the claimed domain.")

    # Urgency / secrecy pressure.
    urgency_hits = [p for p in URGENCY_PHRASES if p in text]
    if urgency_hits:
        flag("urgency-pressure", min(20, 8 * len(urgency_hits)),
             f"Urgency/secrecy language found ({', '.join(urgency_hits[:3])})"
             " — pressure is used to stop you verifying.")

    # Bank-detail change / wire instructions in the message itself.
    bank_hits = [p for p in BANK_CHANGE_PHRASES if p in text]
    if bank_hits:
        flag("bank-change-request", 30,
             f"Message asks for payment to (new) bank/wire details "
             f"({', '.join(bank_hits[:3])}). Any bank-detail change must "
             "go through callback verification to the number on file.")

    # Generic greeting: the sender does not know your name.
    if any(g in body_lower for g in GENERIC_GREETINGS):
        flag("generic-greeting", 10,
             "Generic greeting instead of your name or company — the "
             "sender may not be your real supplier.")

    # Invoice number format mismatch.
    if expected_invoice_prefix:
        numbers = re.findall(r"\b[A-Za-z]{2,}-?\d{3,}\b", body or "")
        if numbers and not any(n.upper().startswith(
                expected_invoice_prefix.upper()) for n in numbers):
            flag("invoice-number-mismatch", 15,
                 f"Invoice number(s) {numbers[:2]} do not match the "
                 f"supplier's usual '{expected_invoice_prefix}' format.")

    return result

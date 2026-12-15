# `invoice_analyzer.py` — Line by Line

I wrote this module to score an invoice email for the classic payment-fraud red flags and explain each one in plain language, so it works both as a triage aid for a mail gateway or ticketing system and as a teaching tool for staff. It answers the fake city-invoice cases and the Ontario supplier bank-change case from the Eftsure Cyber Brief for CFOs (Nov–Dec 2026), where the tells — a lookalike domain, a diverted reply, "urgent, wire to our new account" — were sitting in the message itself. My rule throughout: a high score means "verify out of band before paying", never "this is certainly fraud".

## The module docstring

```python
"""Invoice email red-flag analyzer.
...
It is a triage aid, not a verdict: a high score means "verify out of band
before paying", never "this is certainly fraud".
"""
```

I put the limitation in the docstring on purpose. A scoring tool that sounds like a verdict creates two failures: staff pay anything that scores low, and they ignore the tool after the first false alarm. The docstring also carries a worked example, because the first thing a reader should see is how to call `analyze_invoice`, not how I implemented it.

## Imports

```python
from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from email.utils import parseaddr
from typing import Optional
```

Everything here is standard library. I kept the whole toolkit stdlib-only so a finance team can run it without a dependency review, a package index, or a supply-chain conversation — the code you audit is the code that runs. `from __future__ import annotations` lets me write modern type hints like `list[RedFlag]` and `dict[str, str]` without worrying about the exact Python 3 minor version. `re` is for the invoice-number pattern, `SequenceMatcher` for lookalike-domain similarity, and `parseaddr` for safely pulling an address out of a `From:` header. I deliberately did not write my own email-address parser; header formats are full of edge cases (`"Billing" <billing@example.com>`, comments, folding) that the standard library already handles.

## The phrase lists

```python
URGENCY_PHRASES = (
    "urgent", "immediately", "as soon as possible", "asap", "today only",
    "within 24 hours", "final notice", "account will be suspended",
    "legal action", "do not delay", "time sensitive", "time-sensitive",
    "keep this confidential", "do not tell", "don't tell",
)
```

These are tuples, not lists, because they are constants — nobody should mutate them at runtime and quietly change what the analyzer catches. Notice I grouped urgency and secrecy together. In fraud, they are the same weapon: pressure and isolation both exist to stop you verifying. "Keep this confidential" next to a payment request is not professionalism; it is the attacker removing your second pair of eyes.

```python
BANK_CHANGE_PHRASES = (
    "new bank account", "updated bank details", "changed our bank",
    "new account details", "remit to the following account",
    "wire to", "wire transfer", "banking details have changed",
    "use the account below", "disregard the previous account",
    "previous account is closed", "audit of our accounts",
)
```

This is the most important list in the file. A bank-detail change is the single highest-risk event in accounts payable — it is exactly what cost the Ontario business C$36,000 while it still owed the real supplier in full. I included soft phrases like "audit of our accounts" because attackers dress the change up as routine administration; the Cranbury wiring-instruction fraud used the same "audit" cover story. I match substrings rather than whole words here because I would rather flag a legitimate email for a human glance than miss a dressed-up change request. That trade-off — sensitivity over precision — is right for a triage tool and wrong for an auto-blocker, which is another reason this module only scores.

```python
GENERIC_GREETINGS = (
    "dear customer", "dear client", "dear sir", "dear madam",
    "dear sir/madam", "valued customer", "dear accounts payable",
    "hello dear",
)

FREE_MAIL_DOMAINS = frozenset({
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "icloud.com", "mail.com", "gmx.com", "yandex.com",
})
```

A real supplier who invoices you every month knows your name. A generic greeting suggests the sender bought or scraped a list. It is weak evidence on its own, so later you will see it carries the smallest weight. `FREE_MAIL_DOMAINS` is a `frozenset` because I only ever test membership (`sender_domain in FREE_MAIL_DOMAINS`), and a set makes that test fast and the intent clear; frozen because, again, it is a constant. A legitimate supplier invoices from its own domain, where SPF/DKIM/DMARC can vouch for it. A Gmail address claiming to be your supplier has no such anchor.

## The result types

```python
@dataclass
class RedFlag:
    name: str
    weight: int
    explanation: str
```

A `@dataclass` gives me `__init__`, `__repr__`, and equality for free — exactly what a small data container needs, with no boilerplate to get wrong. Each flag carries three things: a stable machine-readable `name` (so a gateway can route on `"bank-change-request"`), the `weight` it added, and a human `explanation`. I never return a bare score. A number without reasons teaches nothing and cannot be challenged; reasons let a reviewer disagree intelligently.

```python
@dataclass
class InvoiceAnalysis:
    score: int = 0                       # 0 (clean) .. 100 (many flags)
    flags: list[RedFlag] = field(default_factory=list)
```

`field(default_factory=list)` is the line beginners most often get wrong. Writing `flags: list[RedFlag] = []` would share one list across every `InvoiceAnalysis` ever created, so flags from one invoice would leak into the next. `default_factory` calls `list()` fresh for each instance. In a security tool, cross-contamination between analyses is not a cosmetic bug — it is how a clean invoice inherits another invoice's flags, or worse, how you stop trusting the output.

```python
    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "HIGH RISK — do not pay; verify out of band first."
        if self.score >= 30:
            return "SUSPICIOUS — verify sender and bank details before paying."
        if self.score > 0:
            return "LOW — minor flags; normal checks apply."
        return "CLEAN — no red flags found; normal checks still apply."
```

`verdict` is a `@property`, so callers write `result.verdict`, not `result.verdict()`, and it is computed from the current score every time — it can never disagree with the score because it is never stored separately. Read the wording carefully: even the clean verdict says "normal checks still apply". I will not write a tool that tells anyone an invoice is safe. The thresholds (30, 60) are judgement calls, and I chose them so that one serious flag (a bank change, 30) already lands in "suspicious", while two serious flags, or a lookalike domain plus anything, push into "high risk".

```python
    def summary(self) -> str:
        lines = [f"Invoice risk score: {self.score}/100 — {self.verdict}"]
        for flag in self.flags:
            lines.append(f"  [+{flag.weight}] {flag.name}: {flag.explanation}")
        return "\n".join(lines)
```

`summary()` builds a list of lines and joins once, rather than concatenating strings in a loop. It is a small habit, but it keeps formatting in one place: the CLI, a log file, and a ticket comment all show the identical report.

## Two helpers

```python
def _domain_of(address: str) -> str:
    _name, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[-1].strip().lower().strip(">").rstrip(".")
```

The leading underscore marks this as private — an implementation detail callers should not depend on. `parseaddr` splits `"Acme Billing" <billing@acme.com>` into name and address; I throw the name away into `_name` (the underscore tells the reader "intentionally unused"). `address or ""` guards against `None` so a missing header becomes an empty string instead of a crash. `rsplit("@", 1)[-1]` takes everything after the *last* `@`, which is the domain even if the local part contains a quoted `@`. Then I normalise: strip whitespace, lowercase (domains are case-insensitive, and `ACME.COM` must equal `acme.com`), strip a stray `>` left by malformed headers, and `rstrip(".")` to remove the trailing dot of a fully-qualified domain (`acme.com.` is the same domain as `acme.com`, and an attacker would love for you to treat them as different — or the same — at the wrong moment). Normalisation before comparison is a core security habit: most bypasses live in the gap between how a human reads a value and how the code compares it.

```python
def _similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a, b).ratio()
```

`SequenceMatcher` from `difflib` returns a similarity ratio between 0.0 and 1.0 based on matching character sequences. `acme-supplles.com` against `acme-supplies.com` scores well above 0.9; an unrelated domain scores low. I wrapped it in a one-line helper so the *meaning* ("how similar are these domains?") is named, and so I can swap the algorithm later without touching call sites. The first argument is `None` because that parameter is an optional "junk" filter function I do not need.

## `analyze_invoice` — setup

```python
def analyze_invoice(headers: dict[str, str], body: str,
                    expected_domain: Optional[str] = None,
                    expected_invoice_prefix: Optional[str] = None
                    ) -> InvoiceAnalysis:
```

The two `expected_*` parameters are optional because the analyzer must still work on a cold invoice with no supplier history — it just cannot run the comparison checks. When you do know the supplier, pass what you expect; expectation is what turns a generic scanner into a fraud detector, because fraud is defined by deviation from the known-good.

```python
    lower_headers = {k.lower(): v for k, v in headers.items()}
    body_lower = (body or "").lower()
    subject_lower = lower_headers.get("subject", "").lower()
    text = subject_lower + "\n" + body_lower
    result = InvoiceAnalysis()
```

Email header names are case-insensitive (`From`, `from`, `FROM` are the same header), so the first line rebuilds the dict with lowercase keys and every later lookup uses lowercase. If I skipped this, a gateway that passes `"FROM"` would silently disable the sender checks — a fail-open bug. I lowercase the body and subject once, up front, so every phrase check is a simple substring test against already-normalised text; doing `.lower()` inside each check would be slower and easy to forget in one place. `text` joins subject and body because urgency in the subject line ("URGENT: final notice") counts just as much as urgency in the body.

```python
    def flag(name: str, weight: int, explanation: str) -> None:
        result.flags.append(RedFlag(name, weight, explanation))
        result.score = min(100, result.score + weight)
```

This nested function is the heart of the design. Every check below calls `flag(...)` and nothing else — no check touches `result.score` directly. That guarantees two invariants: a flag is never recorded without its weight being added, and the score is capped at 100 via `min(100, ...)`. A capped 0–100 scale is what humans can reason about; "score 135" means nothing. Defining it inside `analyze_invoice` lets it close over `result`, so call sites stay short and readable.

```python
    sender_domain = _domain_of(lower_headers.get("from", ""))
    reply_domain = _domain_of(lower_headers.get("reply-to", ""))
```

`.get(..., "")` returns an empty string for a missing header instead of raising `KeyError`. Missing headers are normal in email; the analyzer should degrade, not crash.

## Check 1: sender domain vs. expected supplier

```python
    if expected_domain:
        expected = expected_domain.lower().removeprefix("www.")
        if sender_domain and sender_domain != expected:
            if _similar(sender_domain, expected) > 0.75 or \
                    expected.split(".")[0] in sender_domain:
                flag("lookalike-sender", 35, ...)
            else:
                flag("unexpected-sender-domain", 20, ...)
```

I normalise the expected domain the same way I normalise the sender — lowercase, and strip a leading `www.` with `removeprefix` (which, unlike `lstrip("www.")`, removes the exact prefix once and cannot eat legitimate leading letters). Then the logic forks on *how* the domain is wrong. A domain that is merely unexpected scores 20: suppliers do change systems, and a subsidiary may invoice you. A domain that is *similar but not equal* scores 35, the highest single weight in the module, because similarity without equality is the signature of deliberate impersonation — nobody registers `acme-supplles.com` by accident. The second condition, `expected.split(".")[0] in sender_domain`, catches the other classic trick: embedding your supplier's name inside the attacker's domain, like `acme-supplies-billing.example.com` or `acme-supplies.com.evil.example`. `split(".")[0]` extracts the supplier's label (`acme-supplies`) and checks whether it appears anywhere in the sender domain. The 0.75 similarity threshold is deliberately generous; lookalikes with one swapped or doubled letter score far above it, and I would rather a human glance at a borderline case.

```python
    if sender_domain in FREE_MAIL_DOMAINS:
        flag("free-mail-sender", 20, ...)
```

This check runs whether or not you supplied an expected domain, and it stacks with the previous one: a Gmail address impersonating a known supplier earns both flags, which is correct — two independent reasons to distrust it.

## Check 2: Reply-To diversion

```python
    if reply_domain and sender_domain and reply_domain != sender_domain:
        flag("reply-to-mismatch", 25, ...)
```

This is the quietest and most dangerous trick in business email compromise. The `From:` looks right, but `Reply-To:` points elsewhere — so when your AP clerk replies "just confirming the new bank details?", the attacker answers "confirmed". Your verification question goes to the fraudster. That is why this scores 25 and why the explanation spells out the consequence, not just the fact. Both domains must be present before I flag; a missing `Reply-To` is normal, since replies then go to the sender.

## Check 3: authentication results

```python
    auth = lower_headers.get("authentication-results", "").lower()
    if auth:
        if "dmarc=fail" in auth or "spf=fail" in auth or "dkim=fail" in auth:
            flag("auth-failure", 30, ...)
```

When your receiving server checks SPF, DKIM, and DMARC, it stamps the outcome in `Authentication-Results`. If that stamp says fail, the message is not verifiably from the claimed domain, whatever the `From:` line says — hence 30 points. I only flag on an explicit failure. A missing header means "no information" (your gateway may not stamp it), and treating absence as failure would flag every message and teach staff to ignore the tool. Distinguishing "known bad" from "unknown" is a recurring theme in my code.

## Check 4: urgency and secrecy

```python
    urgency_hits = [p for p in URGENCY_PHRASES if p in text]
    if urgency_hits:
        flag("urgency-pressure", min(20, 8 * len(urgency_hits)),
             f"Urgency/secrecy language found ({', '.join(urgency_hits[:3])})"
             " — pressure is used to stop you verifying.")
```

The list comprehension collects every phrase that appears. The weight scales with the count — 8 points each — but caps at 20 with `min(...)`, because urgency alone should never convict an invoice; legitimate suppliers do send final notices. Stacking phrases ("urgent", "final notice", "do not tell") is the tell, and the cap keeps this soft signal from drowning the hard ones. The explanation names up to three matched phrases (`urgency_hits[:3]`) so the reviewer sees the actual words, not my summary of them.

## Check 5: bank-change / wire request

```python
    bank_hits = [p for p in BANK_CHANGE_PHRASES if p in text]
    if bank_hits:
        flag("bank-change-request", 30,
             f"Message asks for payment to (new) bank/wire details "
             f"({', '.join(bank_hits[:3])}). Any bank-detail change must "
             "go through callback verification to the number on file.")
```

Unlike urgency, this is a flat 30 — one hit is enough, because the request itself is the risk event. Notice the explanation ends with the *procedure*, not just the warning: callback verification to the number on file. Every flag in this module tells the reader what to do next. A warning without an action is just anxiety. And "the number on file" matters: never call a number from the email itself, because the attacker controls that number.

## Check 6: generic greeting

```python
    if any(g in body_lower for g in GENERIC_GREETINGS):
        flag("generic-greeting", 10, ...)
```

`any(...)` with a generator expression stops at the first match — I only need to know whether one greeting appears, not which or how many, so there is no reason to scan the rest. Ten points: weak alone, meaningful in combination. That is the whole philosophy of the scoring — individually explainable signals that become damning together.

## Check 7: invoice-number format

```python
    if expected_invoice_prefix:
        numbers = re.findall(r"\b[A-Za-z]{2,}-?\d{3,}\b", body or "")
        if numbers and not any(n.upper().startswith(
                expected_invoice_prefix.upper()) for n in numbers):
            flag("invoice-number-mismatch", 15, ...)
```

The regex `\b[A-Za-z]{2,}-?\d{3,}\b` finds invoice-number-shaped tokens: a word boundary, at least two letters, an optional hyphen, at least three digits, a word boundary. So it catches `INV-1042`, `INV1042`, and also the attacker's invented `XYZ999`. The raw string prefix `r"..."` stops Python from interpreting `\b` as a backspace character — always use raw strings for regex. The logic is careful: I only flag when numbers were found *and* none of them starts with the expected prefix. If the body contains no number-shaped token, I say nothing, because the number may be in a PDF attachment I cannot see. Again: absence of evidence is not evidence. Comparison is case-insensitive via `.upper()` on both sides.

Finally, `return result` hands back the score, flags, verdict, and summary as one object.

## Try it

```python
from esnak_payment_fraud.invoice_analyzer import analyze_invoice

result = analyze_invoice(
    headers={
        "From": "billing@acme-supplles.com",
        "Reply-To": "pay@evil.example",
        "Subject": "URGENT final notice",
    },
    body="Dear customer, urgent: wire to our new bank account "
         "immediately. Invoice XYZ999",
    expected_domain="acme-supplies.com",
    expected_invoice_prefix="INV-",
)
print(result.summary())
```

That prints a score of 100/100 with six flags: lookalike sender (+35), Reply-To mismatch (+25), urgency (+20), bank-change request (+30), generic greeting (+10), and invoice-number mismatch (+15), capped at 100. Now run a genuine invoice from `billing@acme-supplies.com` with no Reply-To trick and an `INV-` number, and watch it come back clean. Then remove flags one at a time and see how the verdict moves — that is how you build intuition for the weights.

## What to change for your organisation

- **Feed it your real supplier list.** The analyzer is far stronger with `expected_domain` and `expected_invoice_prefix` per supplier. Pull them from your vendor master, not from the email under review — the whole point is comparing the message against a record the attacker cannot edit.
- **Tune the weights to your mail.** If your suppliers legitimately use "urgent" in every subject, lower that cap; if nobody should ever email you wire instructions, raise the bank-change weight. Change one weight at a time and re-run last month's invoices to see the effect before you deploy it.
- **Add your own phrases.** Local language, your industry's terms, the exact wording of attempts you have already received. The tuples at the top are the intended edit point.
- **Wire it into triage, not auto-pay.** Route scores of 30+ to a human with the `summary()` attached, and 60+ to a hold. Never let a low score release a payment by itself.
- **Parse attachments separately.** This module reads headers and body text. If invoices arrive as PDFs, extract the text first and pass it as `body`, or run the same checks over the extracted text.

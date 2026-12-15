# payment_policy.py — Line by Line: A Policy Engine for the Deepfake Era

I wrote this module because the oldest payment control — "I recognised the person asking" — has stopped working. The Eftsure Cyber Brief for CFOs (Nov–Dec 2026) reports deepfake detections up 165% in a year, describes a $26M wire fraud against Cranbury, NJ built on impersonation, and warns that AI agents that can pay are arriving in finance workflows. When a familiar face and voice can be synthesised, and software can initiate payments, the defence is a policy that does not care how convincing the request sounds. This module encodes that policy as code: amount thresholds, a code word for voice and video requests, cooling-off for new payees, and a freeze after bank-detail changes, returning allow, deny, or escalate with reasons a human can read.

The core idea to carry through this file: *evaluate* every payment request against every rule, collect all the reasons, and only then decide. A payment that trips three rules should say so, not stop at the first.

## 1. The module docstring — why policy must be code

```python
"""Payment approval policy engine.

Deepfake detections rose 165% in a year (Entrust, via the Eftsure brief):
a familiar face or voice on a call is no longer proof that a payment
request is genuine. This engine encodes the policy answers in code:
...
``evaluate`` returns allow / deny / escalate with human-readable reasons,
so the decision can be shown to staff and written to an audit log.
"""
```

I cite the figure and its source in the docstring because policy needs provenance. When someone asks "why do we need a code word, we know each other," the answer is in the file: detections up 165% in a year, and the Cranbury case shows what a single convincing impersonation costs. Controls without a stated reason get removed in the first busy quarter; controls with a reason and a number survive.

The four bullet rules in the docstring are the whole engine in miniature. Notice they are all *friction placed where fraud needs speed or trust*: dual approval above a threshold (one deceived person is not enough), a code word (a synthesised voice does not know a secret never written down), cooling-off for new payees (a brand-new destination is where fraud cashes out), and a freeze after bank changes (the Ontario pattern, defended here at payment time as well as at change time in `vendor_verification.py`). Defence in depth means the same attack meets a control at more than one point.

The example shows a $250,000 payment to a brand-new payee returning `escalate`. That is the Cranbury shape — large, urgent, to someone never paid before — and the engine's answer is neither a blind yes nor a hard no, but "a human with authority must look at this, with these reasons in front of them." Escalation, done well, is where policy and judgement meet.

## 2. Imports

```python
from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
```

`hmac` is the interesting import. I use exactly one function from it, `hmac.compare_digest`, for the code-word comparison — a constant-time comparison borrowed from cryptography. Why that matters gets its own section below; for now, note that the import list already signals the module takes secret comparison seriously. `dataclass`, `field`, `Enum`, and `Optional` are the toolkit's usual building blocks. Standard library only, so this engine can sit inside a payment service, a CLI approval tool, or an agent's guardrail layer without a dependency discussion.

## 3. `Outcome` — three answers, not two

```python
class Outcome(Enum):
    ALLOW = "allow"
    DENY = "deny"
    ESCALATE = "escalate"
```

A binary allow/deny forces every borderline payment into one of two wrong answers: pay a possible fraud, or block a legitimate urgent payment and teach staff to route around the system. The third outcome, `ESCALATE`, is the honest one for most policy trips: "this might be fine, but it has a property fraud also has, so a named human must decide with the reasons visible." Most rules in this engine escalate; only a small set deny outright. That calibration — deny the clearly wrong, escalate the suspicious, allow the ordinary — is what makes a policy engine usable instead of resented.

An `Enum` rather than strings, for the same reason as in `vendor_verification.py`: a typo'd outcome in payment code is not a cosmetic bug. The values are the lowercase strings used in logs and JSON, so serialisation stays trivial via `.value`.

## 4. `PaymentRequest` — everything the policy needs to know

```python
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
```

The three required fields — amount, payee, requester — are the minimum facts of any payment. Everything else has a default chosen to represent the *ordinary, low-risk* case, so a routine payment is three arguments and an unusual one declares its unusual properties. That is API design as security design: the dangerous attributes are opt-in and visible in the calling code, where a reviewer can see them.

Walk the defaults, because each encodes an assumption you should check against your organisation:

- `channel = "email"`, with the comment listing `email | voice | video | portal | agent`. The channel is a first-class policy input because the attack differs by channel: voice and video carry deepfake risk; `agent` — an AI agent initiating payment — carries the risk that software was manipulated by injected instructions in an invoice or email. Even where this version applies no agent-specific rule beyond the general ones, recording the channel means the audit log can answer "how did this request arrive?" and future rules have the data they need. Design for the channel that is coming, not only the ones you have.
- `approvers` defaults to an empty list via `field(default_factory=list)` — each request gets its own list, never a shared one. Approvals are evidence attached to the request; the engine judges whether they are sufficient.
- `payee_known_days = 365`: by default, a payee is assumed long-established. The integrating system should pass the real age from vendor records; the default exists so simple callers are not forced to invent a number, but understand the trade — if your integration forgets to pass this, new-payee cooling-off never triggers. Defaults that assume safety must be wired to real data in production. I would rather state that plainly than hide it.
- `bank_details_changed_days_ago = None` means "no recent change" — `None` for "not applicable" rather than a magic number like `9999`, because `None` cannot accidentally fall inside the freeze window through an arithmetic slip.
- `code_word_given = None`: no code word was offered. Distinct from an empty string, though the check below treats both as missing.
- `wiring_change_requested = False`: this payment does not also ask to change wiring instructions. When it is `True`, that combination — change the destination *and* pay it, in one message — is the Ontario pattern compressed into a single step, and the engine escalates it every time.

`amount` is a `float`. For a policy engine comparing against thresholds, that is fine. For the accounting system that actually moves money, use integer minor units (cents) or `Decimal` — floating-point money in ledgers is how rounding discrepancies are born. Know which layer you are in: this layer decides, it does not settle.

## 5. `Decision` — the answer, with its reasons

```python
@dataclass
class Decision:
    outcome: Outcome
    reasons: list[str]

    def __str__(self) -> str:
        joined = "; ".join(self.reasons) if self.reasons else "within policy"
        return f"{self.outcome.value.upper()}: {joined}"
```

A decision is never just an outcome; it always carries its reasons. This is non-negotiable in my design. A bare `DENY` teaches staff nothing and gives an auditor nothing; `DENY: Code word missing or incorrect for a voice/video request…` trains the operator, justifies the block to the requester, and writes a meaningful audit entry. Reasons are also what make escalation work — the executive receiving the escalation sees *why*, and can decide in seconds instead of re-investigating.

`__str__` renders the decision as one line — `ESCALATE: reason one; reason two` — suitable for a log, a chat alert, or a terminal. The conditional expression handles the empty-reasons case with `"within policy"` rather than printing a dangling colon. Small polish, but the output of a security tool is its user interface; make it read like a sentence a person wrote.

## 6. `PaymentPolicy` — configuration as a dataclass

```python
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
```

The policy is a dataclass, not a class with a hand-written constructor, because it is fundamentally *configuration plus one method*. Declaring the fields with defaults gives me construction, representation, and equality for free, and makes the tunable surface visible at a glance. An organisation's policy becomes a value they can store, version, diff, and test — `PaymentPolicy(dual_approval_threshold=5_000, code_word=...)` — rather than behaviour scattered through code.

The defaults suit a small business, as the docstring says: dual approval at 10,000, executive involvement at 100,000, three days of cooling-off and freeze. These numbers are starting points for a conversation about risk appetite, ideally informed by the ALE (annualised loss expectancy) math elsewhere in this toolkit: if a single fraudulent payment at your threshold would hurt for a year, the threshold is too high. The Cranbury loss — $26M in one wire — is what thresholds exist to make structurally impossible for one person to cause.

`code_word` defaults to `None`, and the evaluation logic treats "voice/video request but no code word configured" as an escalation, not a pass. That is a fail-safe default: forgetting to configure the deepfake defence does not silently disable it; it makes every voice/video request demand out-of-band verification until you configure a word. When a security feature is unconfigured, the safe behaviour is noise, not silence.

`blocked_payees` is a `frozenset` — immutable, hashable, and membership-tested in constant time. A blocklist is reference data the policy should not mutate mid-evaluation, and `frozenset` says so in the type. It defaults to empty: no payee is blocked until you say so, because a wrongly blocked legitimate payee is an operational incident, while the other rules still guard the payment.

## 7. `evaluate` — the engine itself

### 7.1 Setup: collect, do not short-circuit

```python
    def evaluate(self, request: PaymentRequest) -> Decision:
        reasons: list[str] = []
        deny = False
        escalate = False
```

Three accumulators: the reasons, and two flags. The method then runs *every* applicable rule, appending reasons and setting flags, and decides once at the end. I chose accumulation over early return (with two exceptions, next) because a payment tripping three rules is a different signal from one tripping a single rule — it looks like an attack profile, not a paperwork slip — and the human receiving the escalation deserves the full picture in one message, not three round-trips of fix-one-discover-another. It also means the audit log records every property the payment had, which is gold during incident review.

### 7.2 Hard denies: invalid amount and blocklist

```python
        if request.amount <= 0:
            return Decision(Outcome.DENY, ["Amount must be positive."])
        if request.payee.strip().lower() in {
                p.strip().lower() for p in self.blocked_payees}:
            return Decision(Outcome.DENY,
                            [f"Payee '{request.payee}' is on the blocklist."])
```

These two return immediately. A non-positive amount is not a payment at all — it is a data error or a probing attempt — and no other rule's opinion matters. A blocklisted payee is a settled organisational decision ("we do not pay this entity"), and re-litigating it through escalation would only create a social-engineering path around the block. Early return is right when the answer cannot be changed by anything downstream.

The blocklist comparison normalises both sides — strip whitespace, lowercase — because `Acme Fraud LLC ` with a trailing space must not slip past a block on `acme fraud llc`. Attackers and data-entry errors both exploit exact-match comparisons; normalise before you compare identifiers. The set comprehension rebuilds the normalised blocklist on each call, which is fine at this scale; if your blocklist grows to thousands of entries and you evaluate at high volume, precompute the normalised set once when the policy is constructed.

### 7.3 Voice and video: the code word

```python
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
```

This is the deepfake defence, and its logic has three branches worth separating. If the request arrived by voice or video and *no code word is configured*, escalate: the organisation has not set up the defence, so a human must verify out of band — call back on a known number, walk to the person's office, use a separate channel the caller does not control. If a code word *is* configured but the requester did not give it, or gave the wrong one, **deny** — the strongest response in the engine. That calibration is deliberate. A missing code word on a voice request is exactly what a deepfake looks like: the face and voice are perfect, because they are synthesised, but the secret that was never written in email is absent. Paying anyway "because it sounded like the CFO" is the Cranbury failure. Deny, and verify through a known channel; a real executive can re-request properly, a deepfake cannot produce the word.

The comparison uses `hmac.compare_digest` instead of `==`. Ordinary string equality returns as soon as it finds a differing character, so the *time* it takes leaks how many leading characters were correct. An attacker who can measure response timing across many attempts can reconstruct a secret character by character. `compare_digest` always takes the same time regardless of where the mismatch is, closing that side channel. Is a timing attack realistic against a spoken code word? Honestly, it is a stretch — the word is spoken to a human or transcribed, not probed millions of times against an API. But the habit costs one import, it is the correct primitive for comparing any secret, and the day this check sits behind an agent API that *can* be probed at machine speed, the protection is already in place. Use the right primitive before you need it.

Both sides are stripped and lowercased before comparison, because a code word spoken aloud has no case and transcription adds stray spaces. The word's security comes from being secret and never written down, not from punctuation. Choose a word that is memorable, unrelated to the business, and changed when staff who know it leave. And never — the docstring insists, and so do I — put it in email, where a mailbox compromise hands it to the attacker.

Note also what the code word does *not* do: it authenticates the requester, not the payment details. A real executive can still be deceived into authorising a fraudulent payee. That is why the remaining rules still apply to voice requests that pass the code-word check. Layers, always.

### 7.4 Wiring changes never ride along with a payment

```python
        if request.wiring_change_requested:
            escalate = True
            reasons.append(
                "Request includes a wiring-instruction change. Route it "
                "through the vendor verification workflow (callback to the "
                "number on file, dual approval, freeze) — never pay to "
                "changed instructions on the strength of the same message.")
```

If one message says "our bank changed, pay the new account," that message is asking you to change the destination and use it in a single step, leaving no moment where the change is verified independently of the payment it enables. The engine escalates and names the correct route: the vendor verification workflow, with its callback, dual approval, and freeze. The reason text is a signpost to the other module, because in a real incident the operator needs to know *where to go next*, not merely that they are stopped. Design your refusals to route people to the safe path; a refusal with no alternative becomes a workaround waiting to happen.

### 7.5 Recently changed bank details: the freeze at payment time

```python
        if (request.bank_details_changed_days_ago is not None
                and request.bank_details_changed_days_ago
                < self.bank_change_freeze_days):
            escalate = True
            reasons.append(
                f"Payee bank details changed "
                f"{request.bank_details_changed_days_ago} day(s) ago, inside "
                f"the {self.bank_change_freeze_days}-day freeze. Hold or "
                "pay the old account until the freeze expires.")
```

`vendor_verification.py` freezes a change before it activates; this rule is the same defence at the payment layer, in case a change was activated early, processed outside the workflow, or the freeze periods differ. Defence in depth means assuming any single control can be bypassed and asking what catches it next. The `is not None` check comes first so the comparison never runs against `None` — Python's `and` short-circuits, so order is safety here. The comparison is strictly `<`: on the day the freeze expires (`days_ago == freeze_days`), payment may proceed. Boundary conditions in security code deserve this explicit attention; decide whether the boundary day is inside or outside the window, and make the operator and the code agree.

The reason offers the operationally kind option — "hold **or pay the old account**" — because freezing a legitimate supplier's payment entirely creates the pressure that breaks controls. Paying the old, known account keeps business moving while the change matures. Controls that offer a safe way to keep working are controls that survive.

### 7.6 New-payee cooling-off

```python
        if request.payee_known_days < self.new_payee_cooling_off_days:
            escalate = True
            reasons.append(
                f"Payee on file for {request.payee_known_days} day(s), "
                f"inside the {self.new_payee_cooling_off_days}-day "
                "cooling-off for new payees. Verify the payee out of band.")
```

Fraud cashes out to a destination the victim has never paid before — a mule account, a shell company, a "land seller" in a Cranbury-style wire. A payee created yesterday asking for money today is the highest-risk shape in payments, so the engine escalates inside the cooling-off window and demands out-of-band verification of the payee itself: confirm the business exists, confirm the account belongs to it, through channels the requester did not supply. Three days is the default; for large first payments, many organisations use longer, and some cap the first payment amount as well. The principle is that *newness itself* is a risk signal, independent of how legitimate the paperwork looks — because the paperwork is the part the fraudster controls.

### 7.7 Approval thresholds

```python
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
```

`distinct_approvers` is a set comprehension that does two jobs at once: deduplicates (the same approver listed twice counts once — two approvals must mean two people, as in the vendor workflow) and excludes the requester (nobody approves their own payment, ever). Building the cleaned set *before* the threshold checks means both checks judge the same honest count.

At or above the dual-approval threshold — note `>=`, so a payment exactly at the threshold needs dual approval; boundaries should fall on the safe side — fewer than two distinct approvers escalates, with a reason stating the amount, the threshold, and the count found. The `:,.2f` format renders `250,000.00` with thousands separators, because a human verifying a large amount needs to read it correctly at a glance; misread zeros are a real payment-error class.

The executive threshold escalates *unconditionally* — even with two approvers recorded. That is intentional: above this line, the engine does not try to judge whether the recorded approvals include a sufficiently senior person, because it does not know your org chart. It forces a named executive's involvement and a callback confirmation, and lets the human process supply the names. A policy engine should enforce what it can verify and escalate what it cannot, rather than pretend to verify seniority from strings. If your integration can pass approver roles, extend the request with them and check explicitly — but do not weaken this to "two approvers is enough at any amount." The Cranbury wire is the counterexample.

### 7.8 The verdict

```python
        if deny:
            return Decision(Outcome.DENY, reasons)
        if escalate:
            return Decision(Outcome.ESCALATE, reasons)
        return Decision(Outcome.ALLOW, reasons or ["Within policy."])
```

Precedence is deny over escalate over allow: the most severe flag wins, and all accumulated reasons travel with the decision regardless. A denied payment that also tripped escalation rules reports everything, which is what an investigator wants. The final line's `reasons or ["Within policy."]` guarantees an allowed decision still explains itself — an audit log entry that says `ALLOW: Within policy.` is a statement; an empty one is a gap someone must later explain. Every decision, every time, carries its justification. That invariant is the module in one line.

## 8. How the pieces fit together

A caller builds a `PaymentRequest` from whatever arrived — an email instruction, a voice request, an agent's proposed payment — enriches it with facts from vendor records (payee age, recent bank changes, recorded approvals), and calls `policy.evaluate(request)`. The engine hard-denies the invalid and the blocklisted, denies a failed code word, escalates everything with a fraud-shaped property, and allows the ordinary — always with reasons.

Place it in the toolkit's flow: `email_auth.py` and `lookalike.py` reduce forged requests arriving; `vendor_verification.py` governs destination changes; this engine is the last gate before money moves, judging the payment itself. That last gate matters most for the newest channel: when an AI agent can pay, this engine is where you put hard limits the agent cannot talk its way past — thresholds it cannot exceed alone, cooling-off it cannot waive, a code word it cannot invent. An agent manipulated by a malicious invoice still faces a policy that does not read the invoice's persuasive text at all, only the payment's properties. That indifference to persuasion is precisely the point.

## Try it

```python
from esnak_payment_fraud.payment_policy import PaymentPolicy, PaymentRequest

policy = PaymentPolicy(code_word="blue-harbour")

# Ordinary payment: allowed.
print(policy.evaluate(PaymentRequest(
    amount=450, payee="Acme Supplies", requested_by="ap.clerk")))

# Cranbury shape — large, brand-new payee: escalated with reasons.
print(policy.evaluate(PaymentRequest(
    amount=250_000, payee="Land Seller LLC", requested_by="clerk",
    channel="email", payee_known_days=0)))

# Voice request without the code word: denied as a possible deepfake.
print(policy.evaluate(PaymentRequest(
    amount=5_000, payee="Acme Supplies", requested_by="clerk",
    channel="voice")))

# Same request with the code word: allowed.
print(policy.evaluate(PaymentRequest(
    amount=5_000, payee="Acme Supplies", requested_by="clerk",
    channel="voice", code_word_given="blue-harbour")))

# Above the dual-approval threshold with only the requester "approving":
print(policy.evaluate(PaymentRequest(
    amount=15_000, payee="Acme Supplies", requested_by="clerk",
    approvers=["clerk"])))
```

## What to change for your organisation

- **Set thresholds from your loss tolerance, not from my defaults.** Ask: what single fraudulent payment would seriously hurt? Dual approval must bite well below that number, and the executive threshold below the number that ends the year. Revisit after any incident or near-miss.
- **Choose, protect, and rotate the code word.** Pick something memorable and unrelated to the business; share it in person, never in email or chat; change it when anyone who knows it leaves. Consider a different word per executive team so a leak has a smaller blast radius.
- **Wire the request fields to real records.** `payee_known_days` and `bank_details_changed_days_ago` must come from your vendor master data, not from the requester. A field the attacker can fill in is a field that will say whatever the attacker needs.
- **Bind approvers to authenticated identities.** Pass user IDs from your identity provider, not typed names, so "two distinct approvers" means two distinct people and the audit log can prove it.
- **Give the `agent` channel its own, stricter policy.** If AI agents initiate payments, evaluate them with lower thresholds, mandatory cooling-off, and no code-word path — an agent should never be able to satisfy a human-presence control. Treat agent-initiated payments as a distinct risk class from day one.
- **Log every decision and review escalations weekly.** The reasons list is your audit trail and your tuning data. If one rule escalates constantly and is always approved, either the rule is miscalibrated or your process is training people to click through — both need fixing before a real fraud hides in the noise.
- **Add rules as data-like checks, in the same shape.** Currency or country restrictions, first-payment caps for new payees, velocity limits per requester per day — each is a few lines following the accumulate-reasons pattern. Keep `evaluate` the single place payment policy lives, so there is one gate to audit.

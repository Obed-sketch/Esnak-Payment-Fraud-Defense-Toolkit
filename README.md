# Esnak Payment Fraud Defense Toolkit

I am Obed Mireku. Welcome to my cybersecurity world.

This is a practical, runnable toolkit of defenses against payment fraud —
the kind that empties business bank accounts with a single convincing
email. I built it at **Esnak**, my cybersecurity company, after studying
the cases in the Eftsure *Cyber Brief for CFOs* (November–December 2026).
The numbers should worry every finance team:

- **68% of finance leaders say AI is helping fraudsters faster than it is
  strengthening company defenses** (PYMNTS Intelligence / Bottomline
  survey of 150 US treasury and finance executives).
- **Cranbury Township, New Jersey wired about $26 million** to fraudsters
  on fraudulent wiring instructions ahead of a property closing.
  $17.3 million was frozen; about $8.7 million was still unaccounted for.
- **A family business in Ontario lost C$36,000** after fraudsters inserted
  themselves into a supplier email thread and changed the bank account —
  and the business still owed the real supplier in full.
- **Contractors in three US cities** received fake government invoices
  from lookalike addresses, some with city seals and real staff names.
- **Deepfake detections rose 165% in a year** (Entrust research), with
  injection attacks up 224% and social engineering attempts up 520%.
- **Singapore's central bank** is sandboxing AI agents that initiate
  payments — raising the question every finance team must answer: when an
  agent pays a vendor, who checks the payee?

Every module below answers one of those stories with working code. No
third-party packages: everything runs on the Python standard library, so
anyone can clone this repository and run it today.

## Modules

| Module | What it does | Case it answers |
|---|---|---|
| `email_auth.py` | Checks a domain's SPF, DKIM and DMARC records, scores them, and explains the fixes | Spoofed supplier/government email |
| `lookalike.py` | Generates lookalike/typosquat variants of your domain and flags the ones that resolve | Fake city invoices, lookalike sender domains |
| `vendor_verification.py` | Bank-detail change workflow: callback to the number on file → dual approval → freeze period → active, with audit log | Ontario C$36,000 supplier bank-change |
| `payment_policy.py` | Payment approval engine: dual-approval thresholds, code word for voice/video requests, new-payee cooling-off, bank-change freeze | Deepfake approvals; rushed closing wires |
| `invoice_analyzer.py` | Scores an invoice email for red flags: lookalike sender, Reply-To mismatch, urgency, bank-change requests, auth failures | Fake invoices, hijacked threads |
| `agent_guardrails.py` | Guardrails for AI agents that pay: scoped payees, limits, human-approval threshold, hash-chained audit log, kill switch | AI agents that pay (Singapore sandbox) |
| `ale_calculator.py` | ALE math — SLE, ARO, safeguard cost/benefit, residual risk — to price a control before you buy it | Justifying every control above |
| `tabletop.py` | Five tabletop exercises modelled on the real cases, with injects, expected controls and scoring rubrics | Training finance teams before it happens |

## Quickstart

```bash
git clone https://github.com/Obed-sketch/Esnak-Payment-Fraud-Defense-Toolkit.git
cd Esnak-Payment-Fraud-Defense-Toolkit
python examples/demo.py          # every module, offline, in one run
python -m unittest discover -s tests   # 24 tests, no installs needed
```

Check your own domain's email authentication (live DNS):

```python
from esnak_payment_fraud import email_auth, lookalike

print(email_auth.check_domain("yourcompany.com").summary())

for result in lookalike.scan_domain("yourcompany.com"):
    print("Live lookalike:", result.variant.domain, result.addresses)
```

Evaluate a payment request against policy:

```python
from esnak_payment_fraud.payment_policy import PaymentPolicy, PaymentRequest

policy = PaymentPolicy(code_word="blue-harbour")  # agree yours offline
decision = policy.evaluate(PaymentRequest(
    amount=85_000, payee="Acquisition Target LLC",
    requested_by="finance.clerk", channel="video"))
print(decision)   # DENY: code word missing... possible deepfake
```

## Documentation

- **[docs/STACK.md](docs/STACK.md)** — the technology choices explained:
  why Python, why standard-library only, where C++ would fit instead, and
  how this deploys on AWS if a client wants it there.
- **[docs/line-by-line/](docs/line-by-line/)** — every module explained
  line by line, in teaching form: what the code does and why it is
  written that way. Start with
  [vendor_verification](docs/line-by-line/vendor_verification.md), the
  control that stops the Ontario case.

## The principle behind all of it

Payment fraud succeeds when one person, under time pressure, can move
money to changed instructions on the strength of one message. Every
control here attacks that sentence: verify out of band, require two
people, freeze changes, slow down new payees, and make a familiar voice
prove itself. The controls cost almost nothing. The failures cost
$26 million.

## About me

I am Obed Mireku, founder of Esnak. I write about cybersecurity and build
the tools I teach. My books on Amazon:

- *AI & Machine Learning Algorithms in Cybersecurity*
- *Cybersecurity: Theory, Mathematics, and Engineering*
- *Applied & Theoretical Econometrics*

Connect with me on LinkedIn:
https://www.linkedin.com/in/obed-mireku-b6116675

Like the work? Star the repository, and tell me in the issues which
payment-fraud control your organisation is missing.

## License

MIT — see [LICENSE](LICENSE). Use it, adapt it, teach with it. If it
stops one fraudulent wire, it has done its job.

## Sources

- Eftsure, *Cyber Brief for CFOs, November–December 2026*
- PYMNTS Intelligence / Bottomline survey of US treasury and finance
  executives (2026)
- Entrust identity fraud research, covered by CFO Dive (2026)
- NIST SP 800-30 Rev. 1; NIST SP 800-53 Rev. 5; ISO/IEC 27005:2022
- ISC2 CISSP Common Body of Knowledge; CompTIA Security+ SY0-701

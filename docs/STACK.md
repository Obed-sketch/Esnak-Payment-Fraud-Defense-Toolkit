# The Stack: What This Toolkit Is Built With, and Why

I get asked this about every project, so here it is in one place: what
languages and platforms this toolkit uses, what it deliberately does not
use, and how it would run in a client's cloud if they wanted it there.

## What it uses: Python 3, standard library only

Every module in this repository is Python 3.10+ and imports nothing
outside the standard library. That is a decision, not an accident:

- **Readability is a security feature.** The people who must trust a
  payment control — finance leads, auditors, the next engineer — can read
  this code top to bottom and see exactly what it refuses and why. The
  [line-by-line docs](line-by-line/) exist for the same reason.
- **Anyone can run it.** No `pip install`, no dependency that can be
  typosquatted or abandoned, no version conflict. Clone, run the demo,
  run the tests. For a defense toolkit, a supply chain of zero packages
  is itself a control.
- **Python is the security tooling ecosystem's common tongue.** DNS
  checks, log analysis, policy engines, glue between systems — this is
  the work Python dominates, and the people who maintain it already
  speak it.
- **The interesting parts are logic, not speed.** A vendor-change state
  machine, a policy engine, a hash-chained audit log — these run in
  microseconds. The bottleneck is human approval, by design.

Where a library would normally be reached for, I wrote the small piece
myself and documented it: `email_auth.py` contains a minimal DNS TXT
client built on `socket` and `struct` instead of depending on dnspython,
and the tests inject fake resolvers so they run offline.

## What it does not use, and where those tools would fit

### C++ — not needed here; essential elsewhere

Nothing in this toolkit is compute-bound, so C++ would add build
complexity and memory-safety risk for no benefit. Where C++ *does* belong
in a security programme:

- **Endpoint agents** that inspect processes, files and network traffic
  in real time on every machine.
- **High-throughput packet inspection** and protocol parsers that must
  keep up with line-rate traffic.
- **Cryptographic primitives** and anything where constant-time,
  allocation-free execution matters.

My book *Cybersecurity: Theory, Mathematics, and Engineering* covers
this split in Appendix F, a C++/Python/AWS primer: Python to orchestrate
and decide, C++ where the machine must keep up with the wire, AWS to run
it all. This toolkit is the Python layer of that picture.

### AWS — not required to run; here is how it deploys there

You do not need a cloud account to use this code — it runs on a laptop.
But when an Esnak client wants these controls running continuously, AWS
is the natural home, and each module maps cleanly:

| Module | AWS deployment |
|---|---|
| `email_auth.py` | **Lambda** on a schedule (EventBridge) checking client domains; results to **DynamoDB**, alerts via **SNS/SES** when a record weakens |
| `lookalike.py` | **EventBridge** nightly trigger → **Lambda** scan → new live lookalikes to **SNS** alert + **S3** evidence snapshot |
| `vendor_verification.py` | **API Gateway + Lambda** workflow service; change requests and audit log in **DynamoDB** with point-in-time recovery |
| `payment_policy.py` | **Lambda** authorizer-style check called by the payment system before release; decisions logged to **CloudWatch** |
| `invoice_analyzer.py` | **SES** receiving rule → **Lambda** scoring inbound invoices → quarantine/tag via SES actions, high scores to a review queue (**SQS**) |
| `agent_guardrails.py` | **Lambda** guardrail in front of the agent's payment API; hash-chained audit log anchored in **S3 Object Lock** (WORM) so history cannot be rewritten |
| `ale_calculator.py` | Pure functions — runs anywhere; in a client dashboard it is a **Lambda** behind **API Gateway** |
| `tabletop.py` | Static content — facilitator guides served from **S3 + CloudFront**, or printed for the room |

Cross-cutting AWS notes:

- **Identity first:** IAM roles per function, least privilege, no
  long-lived keys. An agent that pays gets its own role scoped to the
  guardrail API and nothing else.
- **Audit logs deserve WORM storage.** The hash chain in
  `agent_guardrails.py` detects tampering; S3 Object Lock prevents it.
  Use both.
- **Secrets** (like the payment code word) belong in **AWS Secrets
  Manager**, rotated, never in code or environment variables in plain
  text.
- **Cost:** at small-business volumes this whole design runs inside a
  few dollars a month of Lambda/DynamoDB/SNS usage — which is the ALE
  argument in `ale_calculator.py` made concrete.

## How this connects to my books

- *Cybersecurity: Theory, Mathematics, and Engineering*, Appendix F —
  the C++/Python/AWS primer this stack follows: Python for decision
  logic, C++ for performance-critical enforcement, AWS for deployment.
- *AI & Machine Learning Algorithms in Cybersecurity* — the AI-vs-AI
  framing behind `invoice_analyzer.py` and `agent_guardrails.py`:
  fraudsters use AI, so defenses must assume it.
- The ALE module is the quantitative risk math from CISSP Domain 1,
  the same worked example I teach in my Risk Management video.

## Summary

Python, standard library only, because the controls must be readable,
runnable and trustworthy. C++ where speed and the endpoint demand it.
AWS when a client wants it always-on. The language is never the point —
the control is.

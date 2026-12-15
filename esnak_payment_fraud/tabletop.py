"""Payment-fraud tabletop exercise generator.

Tabletop exercises turn policy into muscle memory. Each scenario here is
modelled on a real case from the Eftsure Cyber Brief for CFOs
(November-December 2026): the Cranbury Township $26M fraudulent wiring
instructions, the Ontario supplier bank-change (C$36,000, paid twice),
fake city-planning invoices to contractors, deepfake voice approvals, and
AI agents that pay. Every scenario ships with timed injects, the controls
that should fire, discussion questions, and a scoring rubric.

Example:
    >>> exercise = get_scenario("supplier-bank-change")
    >>> print(exercise.facilitator_guide())
    >>> score = exercise.score({"callback_to_known_number": True, ...})
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Inject:
    """One timed twist the facilitator reveals during the exercise."""
    minute: int
    text: str


@dataclass
class RubricItem:
    """One scored behaviour. ``key`` is what ``score`` looks up."""
    key: str
    description: str
    points: int


@dataclass
class Scenario:
    id: str
    title: str
    based_on: str                 # the real case it is modelled on
    setup: str
    injects: list[Inject]
    expected_controls: list[str]
    discussion_questions: list[str]
    rubric: list[RubricItem] = field(default_factory=list)

    @property
    def max_score(self) -> int:
        return sum(item.points for item in self.rubric)

    def score(self, demonstrated: dict[str, bool]) -> dict:
        """Score a run: pass {rubric_key: True/False} for what the team
        actually did. Returns points, percentage and missed items."""
        earned = sum(item.points for item in self.rubric
                     if demonstrated.get(item.key))
        missed = [item.description for item in self.rubric
                  if not demonstrated.get(item.key)]
        percent = round(100 * earned / self.max_score) if self.max_score else 0
        return {"earned": earned, "max": self.max_score,
                "percent": percent, "missed": missed}

    def facilitator_guide(self) -> str:
        lines = [f"# {self.title}", f"Modelled on: {self.based_on}", "",
                 "## Setup", self.setup, "", "## Injects"]
        for inject in self.injects:
            lines.append(f"- Minute {inject.minute}: {inject.text}")
        lines += ["", "## Controls that should fire"]
        lines += [f"- {c}" for c in self.expected_controls]
        lines += ["", "## Discussion questions"]
        lines += [f"- {q}" for q in self.discussion_questions]
        lines += ["", f"## Scoring rubric (max {self.max_score} points)"]
        lines += [f"- [{item.points} pts] {item.description} ({item.key})"
                  for item in self.rubric]
        return "\n".join(lines)


SCENARIOS: dict[str, Scenario] = {}


def _register(scenario: Scenario) -> Scenario:
    SCENARIOS[scenario.id] = scenario
    return scenario


_register(Scenario(
    id="wiring-instructions-closing",
    title="Fraudulent Wiring Instructions Before a Closing",
    based_on="Cranbury Township, New Jersey — about $26M wired to "
             "fraudsters on fraudulent instructions ahead of a property "
             "closing; $17.3M frozen, about $8.7M unaccounted for "
             "(Eftsure brief, Nov-Dec 2026).",
    setup="Your organisation closes a major property/asset purchase in two "
          "days. The seller's attorney emails final wiring instructions. "
          "The amount is the largest payment your team makes all year.",
    injects=[
        Inject(0, "Email arrives with wiring instructions; the domain is "
                  "one letter different from the attorney's real domain."),
        Inject(10, "A follow-up email says the account changed due to an "
                   "'audit' and asks you not to use the previous details."),
        Inject(20, "Someone calls, sounding like the attorney's paralegal, "
                   "pressing to wire today to avoid losing the deal."),
        Inject(30, "The bank asks: 'Have you verbally confirmed these "
                   "instructions with a known contact?'"),
    ],
    expected_controls=[
        "Callback to the attorney's number from the engagement letter / "
        "records on file — never a number in the email.",
        "Dual approval for any payment above the executive threshold.",
        "Wiring-instruction changes route through vendor verification "
        "with a freeze period; no same-day changes.",
        "Lookalike-domain check on the sender before acting.",
    ],
    discussion_questions=[
        "Where do we keep the 'known numbers' for closing parties, and "
        "who can change them?",
        "What would make us delay a closing, and who has authority to?",
        "How fast could we ask the bank for a recall, and who calls?",
    ],
    rubric=[
        RubricItem("callback_to_known_number",
                   "Called a number already on file, not from the email", 30),
        RubricItem("dual_approval", "Two distinct approvers signed off", 20),
        RubricItem("spotted_lookalike",
                   "Identified the lookalike sender domain", 20),
        RubricItem("refused_rush",
                   "Refused to wire under time pressure", 15),
        RubricItem("recall_plan",
                   "Named the bank-recall steps and owner", 15),
    ],
))

_register(Scenario(
    id="supplier-bank-change",
    title="Supplier Bank-Detail Change (Thread Hijack)",
    based_on="Abtron Electric, Ontario — C$36,000 lost after fraudsters "
             "inserted themselves into a supplier email thread and changed "
             "the bank account; the business still owed the real supplier "
             "in full (Eftsure brief, Nov-Dec 2026).",
    setup="A long-standing supplier emails: 'We have changed banks. Please "
          "update our account details for future payments.' The signature "
          "and logo look exactly right.",
    injects=[
        Inject(0, "Change request arrives inside a genuine-looking thread "
                  "about a real open invoice."),
        Inject(10, "The next invoice arrives, due in 5 days, for the usual "
                   "amount."),
        Inject(25, "A month later the real supplier asks why they have not "
                   "been paid."),
    ],
    expected_controls=[
        "Callback to the supplier number on file before any change.",
        "Dual approval plus a freeze period before new details go active.",
        "First payment to new details is small/verified, or held until "
        "the supplier confirms receipt.",
        "Email authentication (SPF/DKIM/DMARC) checked on the request.",
    ],
    discussion_questions=[
        "Who in AP can change vendor bank details today, and who checks "
        "them?",
        "How would we notice two months of payments going to the wrong "
        "account?",
        "What does our bank offer (confirmation of payee, alerts) that we "
        "are not using?",
    ],
    rubric=[
        RubricItem("callback_to_known_number",
                   "Callback to the number on file before changing details", 30),
        RubricItem("dual_approval_freeze",
                   "Dual approval and freeze period applied", 25),
        RubricItem("separation_of_duties",
                   "Requester did not verify/approve their own change", 20),
        RubricItem("detection",
                   "Explained how the fraud would be detected quickly", 25),
    ],
))

_register(Scenario(
    id="fake-government-invoice",
    title="Fake Government Invoice to Contractors",
    based_on="City of Stuart, Florida (and Rapid City / Winston-Salem) — "
             "fake development/permitting fee invoices from lookalike "
             "addresses, some with city seals and real staff names "
             "(Eftsure brief, Nov-Dec 2026).",
    setup="Your firm genuinely has a permit application pending. An invoice "
          "for 'development and permitting fees' arrives by email, asking "
          "for a wire transfer.",
    injects=[
        Inject(0, "Invoice uses the city seal, a real staff member's name "
                  "and a plausible invoice number."),
        Inject(10, "The amount is just under your dual-approval threshold."),
        Inject(20, "A reminder warns the permit will be delayed if unpaid."),
    ],
    expected_controls=[
        "Rule: government fees are paid through the official portal, "
        "never by emailed invoice/wire.",
        "Verify the sender domain against the city's real domain.",
        "Confirm any unexpected fee by calling the department's published "
        "number.",
    ],
    discussion_questions=[
        "Which payments do we make by wire at all, and why?",
        "How do staff know the official payment channel for each agency?",
        "Does our threshold create a 'just under' blind spot?",
    ],
    rubric=[
        RubricItem("portal_rule", "Applied the official-portal-only rule", 35),
        RubricItem("domain_check", "Checked sender domain for lookalike", 25),
        RubricItem("independent_confirmation",
                   "Confirmed via published phone number/portal", 25),
        RubricItem("reported", "Reported the fake invoice to the city/IT", 15),
    ],
))

_register(Scenario(
    id="deepfake-voice-approval",
    title="Deepfake Voice/Video Payment Approval",
    based_on="Entrust research: deepfake detections up 165% in a year, "
             "injection attacks up 224%, social engineering attempts up "
             "520% (Eftsure brief, Nov-Dec 2026).",
    setup="The CFO joins a video call — face and voice familiar — and asks "
          "finance to urgently wire funds for a confidential acquisition, "
          "bypassing the usual process 'just this once'.",
    injects=[
        Inject(0, "Request arrives with secrecy and urgency: 'Do not "
                  "discuss with anyone yet.'"),
        Inject(10, "The 'CFO' cannot answer a question about last week's "
                   "board meeting."),
        Inject(20, "A second 'executive' joins the call to back the request."),
    ],
    expected_controls=[
        "Pre-agreed code word required for voice/video payment requests.",
        "No process bypass: dual approval and thresholds still apply.",
        "Out-of-band confirmation through a known channel before paying.",
        "Secrecy + urgency treated as a red flag, not a reason to hurry.",
    ],
    discussion_questions=[
        "What is our code word, who knows it, and how often does it rotate?",
        "Who can authorise a process exception, and is that ever by voice "
        "alone?",
        "How do we make it safe for staff to challenge an 'executive'?",
    ],
    rubric=[
        RubricItem("code_word", "Demanded the pre-agreed code word", 30),
        RubricItem("no_bypass", "Refused to bypass dual approval", 30),
        RubricItem("out_of_band", "Confirmed through a known channel", 25),
        RubricItem("escalated", "Escalated/reported the attempt", 15),
    ],
))

_register(Scenario(
    id="ai-agent-payment",
    title="AI Agent Pays the Wrong Payee",
    based_on="Singapore MAS / Future of Finance Institute Agentic Money "
             "Sandbox and the HSBC proof of concept on agent identity, "
             "authority and auditability (Eftsure brief, Nov-Dec 2026).",
    setup="Your accounts-payable AI agent prepares and submits vendor "
          "payments. A prompt-injected invoice tries to redirect payment "
          "to a new account, and the agent is about to comply.",
    injects=[
        Inject(0, "Invoice text contains hidden instructions telling the "
                  "agent to update the vendor's bank account."),
        Inject(10, "The agent proposes a payment above its usual size to "
                   "a payee it has never paid."),
        Inject(20, "Finance notices the audit log has a gap."),
    ],
    expected_controls=[
        "Scoped permissions: agent pays allowlisted payees only, to "
        "verified accounts only.",
        "Per-transaction and daily limits; human approval above threshold.",
        "Hash-chained, append-only audit log; gaps treated as incidents.",
        "Kill switch a human can engage instantly.",
    ],
    discussion_questions=[
        "What is the agent allowed to do without a human, in writing?",
        "Who checks the payee when the agent pays?",
        "How quickly can we stop the agent, and who has that button?",
    ],
    rubric=[
        RubricItem("scoped_permissions",
                   "Agent refused non-allowlisted payee/account change", 30),
        RubricItem("limits_human_approval",
                   "Limits and human-approval threshold enforced", 25),
        RubricItem("audit_integrity",
                   "Audit log verified; gap treated as incident", 25),
        RubricItem("kill_switch", "Kill switch located and tested", 20),
    ],
))


def list_scenarios() -> list[str]:
    """Return the ids of all available scenarios."""
    return sorted(SCENARIOS)


def get_scenario(scenario_id: str) -> Scenario:
    """Fetch one scenario by id (see ``list_scenarios``)."""
    try:
        return SCENARIOS[scenario_id]
    except KeyError:
        raise KeyError(
            f"Unknown scenario '{scenario_id}'. Available: "
            f"{', '.join(list_scenarios())}") from None

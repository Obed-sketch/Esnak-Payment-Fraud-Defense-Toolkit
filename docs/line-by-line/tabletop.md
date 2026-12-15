# `tabletop.py` — Line by Line

I wrote this module to turn real payment-fraud cases into tabletop exercises a finance team can run in under an hour: a setup, timed injects the facilitator reveals, the controls that should fire, discussion questions, and a scoring rubric. Every scenario is modelled on a case from the Eftsure Cyber Brief for CFOs (Nov–Dec 2026) — the Cranbury Township $26M fraudulent wiring instructions, the Ontario supplier bank-change that cost C$36,000, fake city-planning invoices, deepfake voice approvals with detections up 165%, and AI agents that pay. Policy on paper does not stop a wire at 4:55 p.m. on a Friday; muscle memory does, and muscle memory is built by rehearsing the exact moment of pressure.

## The module docstring

```python
"""Payment-fraud tabletop exercise generator.

Tabletop exercises turn policy into muscle memory. Each scenario here is
modelled on a real case from the Eftsure Cyber Brief for CFOs
(November-December 2026): ...
Example:
    >>> exercise = get_scenario("supplier-bank-change")
    >>> print(exercise.facilitator_guide())
    >>> score = exercise.score({"callback_to_known_number": True, ...})
"""
```

The docstring names the source cases deliberately. When a participant says "that would never happen here", the facilitator can point at Cranbury and Ontario and answer: it happened there, to people with processes too. The example shows the whole workflow in three lines — fetch a scenario, print the facilitator guide, score the run — because that is all a facilitator needs to know to use the module.

## Imports

```python
from __future__ import annotations

from dataclasses import dataclass, field
```

Standard library only, like the rest of the toolkit. A tabletop tool gets run on whatever laptop is in the room, possibly offline, possibly locked down; if it needs a package install, the exercise does not happen. `field` is here for the mutable-default problem you will see in `Scenario`.

## The three building blocks

```python
@dataclass
class Inject:
    """One timed twist the facilitator reveals during the exercise."""
    minute: int
    text: str
```

An inject is a timed twist: at minute 10, this new fact lands. Timing is the pedagogy. Fraud does not arrive as one obvious request; it escalates — a plausible email, then a change, then a phone call pressing for today. Revealing injects on a clock recreates that escalation and shows you where the team's process bends. A dataclass with two fields is all this needs to be; the discipline is in writing good injects, not in clever code.

```python
@dataclass
class RubricItem:
    """One scored behaviour. ``key`` is what ``score`` looks up."""
    key: str
    description: str
    points: int
```

A rubric item scores a *behaviour*, not a person and not an opinion: "Called a number already on file, not from the email — 30 points". The `key` is the stable machine-readable identifier (`callback_to_known_number`) that scoring looks up, while `description` is the human sentence shown in the guide and in the missed-items list. Separating the two means you can reword a description for your organisation without breaking saved scores, and keys stay consistent across scenarios — `callback_to_known_number` and `dual_approval` recur, because the same controls save you in case after case.

```python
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
```

`based_on` is a required field, not an optional garnish. Every scenario must state the real case it is modelled on, with figures, because that grounding is what makes a room take the exercise seriously. `rubric` defaults to an empty list via `field(default_factory=list)` — never `= []`, which would share one list across all scenarios and let one scenario's rubric leak into another. The default exists so you can draft a scenario and add scoring later; the shipped scenarios all carry full rubrics. Field order follows the facilitator's flow: what it is, what really happened, the setup you read aloud, the injects you reveal, the controls you listen for, the questions you ask, and how you score.

## Scoring a run

```python
    @property
    def max_score(self) -> int:
        return sum(item.points for item in self.rubric)
```

`max_score` is computed, never stored, so it can never disagree with the rubric if someone edits the points. Every shipped rubric totals 100, which makes the percentage intuitive, but the code does not assume that — it sums whatever the rubric contains.

```python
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
```

The facilitator passes a dict of what the team *actually did* — `{rubric_key: True/False}` — and gets back earned points, the maximum, a percentage, and the descriptions of everything missed. Three details to notice. First, `demonstrated.get(item.key)` returns `None` for a key the facilitator forgot to record, and `None` is falsy, so an unrecorded behaviour counts as not demonstrated. That is the safe direction: in an exercise, as in an audit, undocumented means it did not happen. Second, the generator expression inside `sum(...)` with its `if` filter is the whole scoring loop in one readable line — no accumulator variable to initialise wrong. Third, the percentage guards against division by zero: `... if self.max_score else 0`, so a draft scenario with an empty rubric scores 0% instead of crashing the facilitator's session.

The `missed` list is the real output. A percentage tells leadership how the run went; the missed behaviours tell you what to fix before the next run — "Requester did not verify/approve their own change" is an action item, not a grade. Weighting carries the teaching too: callback verification is worth 30 points in the bank-change scenario, the single heaviest item, because that one behaviour defeats the entire fraud. If a team scores 55% but earned the callback and the freeze, they are safer than a team scoring 70% without them — say that out loud when you debrief.

## The facilitator guide

```python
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
```

This renders the scenario as Markdown, because Markdown prints cleanly, pastes into any wiki or ticket, and needs no rendering library. The method builds a list of lines and joins once at the end — the same habit as elsewhere in the toolkit — and uses `lines += [...]` with list comprehensions to turn each section into bullet lines. The rubric lines include both the points and the key, e.g. `- [30 pts] Callback to the number on file before changing details (callback_to_known_number)`, so the facilitator can score straight from the printed guide by copying keys into the `score(...)` dict. One honest warning to facilitators: the guide contains the injects and the expected controls, so it is for your eyes only. Participants get the setup and the injects as you reveal them; if they read ahead, you are testing reading comprehension, not readiness.

## The registry

```python
SCENARIOS: dict[str, Scenario] = {}


def _register(scenario: Scenario) -> Scenario:
    SCENARIOS[scenario.id] = scenario
    return scenario
```

Scenarios live in a module-level dictionary keyed by id, populated at import time by `_register(...)` calls. I chose this over a list you search, or a class hierarchy, because lookup by id is the only operation anyone needs and a dict makes it instant and obvious. `_register` returns the scenario it registered, which keeps the door open to decorators or chaining later, and the leading underscore marks it as internal — adding a scenario is done by editing this file, deliberately, not by outside code mutating the registry at runtime. The trade-off is that a duplicate id would silently overwrite; with five scenarios in one file, reviewed together, I accept that. If your organisation grows this to dozens of scenarios across files, add a duplicate check in `_register` — two lines, worth it at that scale.

## The five scenarios

Each `_register(Scenario(...))` call follows the same shape, so I will walk the first in detail and then draw out what each of the others teaches.

```python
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
    ...
))
```

Notice how the injects escalate the way the real attack does. Minute 0 is the lookalike domain — one letter different, exactly what `invoice_analyzer.py` in this toolkit flags at +35. Minute 10 is the account change with the "audit" cover story. Minute 20 adds a human voice and time pressure, because a voice collapses scepticism that an email alone would not. Minute 30 is the moment of rescue that real teams miss: the bank literally asking whether you confirmed with a known contact. The expected controls answer each inject — callback to the number from the engagement letter, dual approval above the executive threshold, a freeze on wiring-instruction changes, a lookalike-domain check — and the discussion questions go at the organisational gaps underneath: where do the known numbers live, who can change them, who may delay a closing, and how fast can you ask the bank for a recall? The rubric weights the callback heaviest (30), then dual approval and spotting the lookalike (20 each), then refusing the rush and knowing the recall plan (15 each). The recall item matters: in Cranbury, $17.3M was frozen because someone moved fast. Recovery speed is a control, and it must be rehearsed before you need it.

**`supplier-bank-change`** models the Ontario case: fraudsters inside a genuine-looking supplier thread change the bank account, C$36,000 goes to the wrong place, and the business still owes the real supplier in full. The injects are quieter — a change request inside a real thread, a normal invoice five days later, and the real supplier asking a month afterwards why they have not been paid. That last inject is the detection lesson: this fraud is usually discovered by the victim's counterparty, weeks later. The rubric rewards the callback (30), dual approval plus a freeze period (25), separation of duties so the requester cannot verify their own change (20), and explaining how the fraud would be detected quickly (25). Run this one with your actual AP team; it is the most common fraud in the set.

**`fake-government-invoice`** models the fake city-planning and permitting invoices sent to contractors, some with city seals and real staff names. The setup exploits a genuine pending permit — the best frauds attach to something real. The injects add an amount just under the dual-approval threshold, which should start a hard conversation about whether your threshold creates a "just under" blind spot, and a reminder threatening delay. The heaviest rubric item (35) is the structural rule: government fees are paid through the official portal, never by emailed invoice or wire. A rule about *channels* beats vigilance about *messages*, because it removes the decision from the pressured moment entirely.

**`deepfake-voice-approval`** models the deepfake surge — detections up 165% in a year in the Entrust research cited by the brief. The "CFO" on video asks for an urgent, confidential wire bypassing process "just this once"; the injects add secrecy, a question about last week's board meeting that the fake cannot answer, and a second "executive" joining to back the request. The controls are pre-agreed before any call happens: a code word for voice/video payment requests, no process bypass, out-of-band confirmation through a known channel, and treating secrecy plus urgency as a red flag rather than a reason to hurry. The discussion question I insist on: how do we make it safe for staff to challenge an "executive"? If challenging the real CFO carries a career cost, nobody will challenge the fake one.

**`ai-agent-payment`** models the agentic-money case: your AP agent prepares and submits payments, and a prompt-injected invoice instructs it to update the vendor's bank account. The injects escalate from hidden instructions in invoice text, to an unusually large payment to a never-paid payee, to a gap in the audit log. The expected controls are precisely what `agent_guardrails.py` implements — scoped permissions, per-transaction and daily limits with a human-approval threshold, a hash-chained audit log where gaps are incidents, and a kill switch. Run this scenario alongside the guardrails code: let the team watch the guard refuse the redirected payment, then discuss who holds the kill switch and how fast they can reach it.

## Fetching scenarios

```python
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
```

`list_scenarios` returns the ids sorted, so menus and error messages are stable between runs — `sorted(SCENARIOS)` iterates the dict's keys and sorts them in one step. `get_scenario` catches the bare `KeyError` and re-raises with a message that names the bad id *and lists the valid ones*, because a facilitator who mistypes `supplier-bank-changes` five minutes before a session needs the correct id, not a traceback. The `from None` suppresses the chained original exception so the helpful message is the one that shows. Error messages are user interface; this one is written for a person under time pressure, which is exactly who uses this module.

## Try it

```python
from esnak_payment_fraud.tabletop import get_scenario, list_scenarios

print(list_scenarios())
# ['ai-agent-payment', 'deepfake-voice-approval', 'fake-government-invoice',
#  'supplier-bank-change', 'wiring-instructions-closing']

exercise = get_scenario("supplier-bank-change")
print(exercise.facilitator_guide())

score = exercise.score({
    "callback_to_known_number": True,
    "dual_approval_freeze": True,
})
print(score)
# {'earned': 55, 'max': 100, 'percent': 55,
#  'missed': ['Requester did not verify/approve their own change',
#             'Explained how the fraud would be detected quickly']}
```

Read the guide, then run the exercise with a colleague: read the setup aloud, reveal each inject at its minute, and note what they actually do before you score it. Then re-run the same scenario a month later and compare the missed lists — shrinking misses, not rising percentages, are the sign the controls are becoming muscle memory.

## What to change for your organisation

- **Localise the details.** Replace generic thresholds, portals, and approval titles with your real ones. An exercise about "the executive threshold" teaches less than one about your actual $25,000 dual-approval limit and the two named approvers.
- **Add your own near-misses.** A fraudulent invoice your team actually received — sanitised — makes the best scenario you will ever run. Register it the same way, with `based_on` stating what really happened and when.
- **Adjust rubric weights to your risk.** If callback verification is already enforced by your payment system, shift points toward detection and recall. Keep the total at 100 so scores stay comparable across runs.
- **Run them on a cadence, not once.** Quarterly, rotating scenarios, with new joiners in AP and finance always included. Record `score(...)` output each time and track the missed items as actions with owners.
- **Bring the bank into the room.** For the wiring-instructions scenario, invite your bank's fraud contact to explain their recall process and confirmation-of-payee options. The discussion questions about recall speed deserve authoritative answers.
- **Keep the guide from participants.** Print only the setup for the room; injects and expected controls stay with the facilitator until the debrief.

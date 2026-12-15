# `ale_calculator.py` — Line by Line

I wrote this module to put a defensible annual dollar figure on payment-fraud risk and on the safeguards that reduce it, using the quantitative risk math from CISSP Domain 1: SLE, ALE, net benefit, and residual risk. It answers the boardroom side of every case in the Eftsure Cyber Brief for CFOs (Nov–Dec 2026) — after a Cranbury-scale wire fraud or an Ontario-style bank-change loss, leadership asks "what would prevention have been worth?", and this is how I answer with arithmetic instead of adjectives. The worked example is the same one from my Risk Management / ALE Math video, so the code and the teaching match.

## The module docstring

```python
"""Payment-fraud ALE (Annualized Loss Expectancy) calculator.

The quantitative risk math from CISSP Domain 1, applied to payment fraud:

    SLE = AV x EF          (single loss expectancy)
    ALE = SLE x ARO        (annualized loss expectancy)
    Net benefit = (ALE_before - ALE_after) - annual safeguard cost
    Residual risk = ALE_after
...
"""
```

I put the four formulas at the top because they *are* the module — everything below is those formulas with validation and presentation. If a reader learns nothing else, they learn that a safeguard is worth buying when the risk it removes each year exceeds what it costs each year, and that the risk remaining afterwards (residual risk) is a number leadership consciously accepts, not a surprise. The docstring also states the worked-example figures up front — asset value $200,000, exposure factor 0.60, SLE $120,000, ARO 0.25, ALE $30,000/year, a $12,000/year safeguard dropping ALE to $4,000, net benefit $14,000/year — so you can check the code against known answers as you read.

## Imports

```python
from __future__ import annotations

from dataclasses import dataclass
```

One import. This module needs nothing beyond a dataclass, and I like that: risk arithmetic should be auditable at a glance, with no library quietly rounding, converting currencies, or fetching rates behind your back. Standard library only, like the rest of the toolkit, means the numbers you see are the numbers the formulas produce.

## `single_loss_expectancy` — SLE = AV × EF

```python
def single_loss_expectancy(asset_value: float, exposure_factor: float) -> float:
    """SLE = AV x EF. Exposure factor is the fraction of value lost in
    one incident, between 0 and 1."""
    if asset_value < 0:
        raise ValueError("Asset value cannot be negative.")
    if not 0.0 <= exposure_factor <= 1.0:
        raise ValueError("Exposure factor must be between 0 and 1.")
    return asset_value * exposure_factor
```

Two ideas live here. First, the definitions: asset value (AV) is what the thing at risk is worth — for payment fraud, think of the annual payment flow exposed, or the cash a single fraudulent wire could reach. The exposure factor (EF) is the *fraction* of that value one incident destroys. EF is where honest estimation happens: a single diverted supplier payment might be 0.05 of the exposed flow; a Cranbury-style closing wire could be most of it. SLE is then simply what one incident costs you.

Second, the validation. I raise `ValueError` on a negative asset value or an EF outside 0–1, rather than clamping or quietly computing nonsense. An EF of 60 (someone typed a percentage instead of a fraction) would otherwise produce an SLE sixty times the asset value, and that garbage figure would sail into a board deck. Failing loudly at the point of the mistake is a security habit as much as a programming one: inputs to a decision tool get checked at the boundary. The chained comparison `0.0 <= exposure_factor <= 1.0` is Python reading the way the maths reads, and `not (...)` turns "outside the range" into one clear condition. Note the boundaries are inclusive: EF 0 (incident costs nothing) and EF 1 (total loss) are legitimate, if extreme, inputs.

## `annualized_loss_expectancy` — ALE = SLE × ARO

```python
def annualized_loss_expectancy(sle: float, aro: float) -> float:
    """ALE = SLE x ARO. ARO is how often the incident is expected per
    year (0.25 = once every four years)."""
    if aro < 0:
        raise ValueError("ARO cannot be negative.")
    return sle * aro
```

ARO, the annualized rate of occurrence, converts "what one incident costs" into "what this risk costs per year on average". The docstring's example matters: ARO 0.25 means once every four years, and ARO can exceed 1 — a fraud attempt that succeeds three times a year has ARO 3.0. This is the step people skip when they say "we have never been hit, so the risk is zero". ALE forces the honest question: over a decade, how often does this happen to organisations like ours? There is deliberately no upper-bound check on ARO, only the negative check, because frequent incidents are real. I also do not validate `sle` here: SLE is produced by `single_loss_expectancy`, which already validated its inputs, and re-checking everywhere creates noise. Validate at the boundary where untrusted numbers enter; trust your own functions after that.

## `SafeguardAnalysis` — the result object

```python
@dataclass
class SafeguardAnalysis:
    asset_value: float
    sle_before: float
    ale_before: float
    sle_after: float
    ale_after: float          # = residual risk per year
    safeguard_annual_cost: float
    risk_removed: float       # ale_before - ale_after
    net_benefit: float        # risk_removed - safeguard cost
```

I return a dataclass rather than a tuple or a dict because the fields have names that matter in a finance conversation, and `result.net_benefit` cannot be confused with `result.risk_removed` the way `result[6]` and `result[7]` can. The inline comments tie each field back to the formulas in the docstring — `ale_after` *is* the residual risk, and saying so at the definition stops readers hunting for a separate residual-risk field. Notice the object stores both the inputs that matter (`asset_value`, `safeguard_annual_cost`) and every intermediate (SLE and ALE, before and after). A decision-maker should be able to audit the whole chain from one object, not re-derive it.

```python
    @property
    def residual_risk(self) -> float:
        return self.ale_after

    @property
    def worth_it(self) -> bool:
        return self.net_benefit > 0
```

These are `@property` methods: computed on access, never stored, so they can never disagree with the fields they derive from. `residual_risk` exists because "residual risk" is the term leadership and auditors use, even though mechanically it is just ALE after the safeguard — naming the concept in code keeps the conversation and the code in the same language. `worth_it` is strictly `> 0`: a safeguard that exactly breaks even is not "worth it" on these numbers, and the summary below says so in those words. That is a deliberate, conservative reading — if you want to buy it for compliance or peace of mind, do so knowingly, not because the tool rounded in your favour.

```python
    def summary(self) -> str:
        verdict = ("worth it" if self.worth_it
                   else "not worth it on these numbers")
        return "\n".join([
            f"Asset value (AV):            ${self.asset_value:,.0f}",
            f"SLE before:                  ${self.sle_before:,.0f}",
            f"ALE before:                  ${self.ale_before:,.0f}/year",
            f"SLE after safeguard:         ${self.sle_after:,.0f}",
            f"ALE after (residual risk):   ${self.ale_after:,.0f}/year",
            f"Risk removed:                ${self.risk_removed:,.0f}/year",
            f"Safeguard cost:              ${self.safeguard_annual_cost:,.0f}/year",
            f"Net benefit:                 ${self.net_benefit:,.0f}/year "
            f"({verdict})",
        ])
```

The format spec `:,.0f` is doing quiet, important work: thousands separators and zero decimal places. Risk estimates do not deserve cents — printing `$14,000.00` pretends to a precision the inputs never had, and false precision is how estimates get treated as facts. Whole dollars say "this is an estimate, reason about it". The labels are padded so the figures align in a column, because this output is meant to be pasted into an email or a slide. And the verdict wording, "not worth it *on these numbers*", leaves the door open honestly: change the assumptions and the answer may change, which is exactly the discussion I want to provoke.

## `analyze_safeguard` — before, after, and the price of the decision

```python
def analyze_safeguard(asset_value: float, exposure_factor: float, aro: float,
                      safeguard_annual_cost: float,
                      exposure_factor_after: float, aro_after: float
                      ) -> SafeguardAnalysis:
    """Compare ALE before/after a safeguard and price the decision."""
    sle_before = single_loss_expectancy(asset_value, exposure_factor)
    ale_before = annualized_loss_expectancy(sle_before, aro)
    sle_after = single_loss_expectancy(asset_value, exposure_factor_after)
    ale_after = annualized_loss_expectancy(sle_after, aro_after)
    risk_removed = ale_before - ale_after
    return SafeguardAnalysis(
        asset_value=asset_value,
        sle_before=sle_before, ale_before=ale_before,
        sle_after=sle_after, ale_after=ale_after,
        safeguard_annual_cost=safeguard_annual_cost,
        risk_removed=risk_removed,
        net_benefit=risk_removed - safeguard_annual_cost,
    )
```

The signature itself teaches the model. A safeguard can work on either lever: reduce the exposure factor (a freeze period and dual approval mean a successful fraud takes less, or is caught smaller) or reduce the ARO (callback verification means the fraud succeeds less often). Most real controls move both, so I ask for both "after" values explicitly rather than assuming one stays fixed. Forcing the caller to state `exposure_factor_after` and `aro_after` forces them to articulate *how* the safeguard helps — that articulation is half the value of the exercise.

The body is four calls to the two primitive functions, then two subtractions. I did not inline `asset_value * exposure_factor` here, even though it would be shorter, because reusing `single_loss_expectancy` means the validation runs on the "after" numbers too — an `exposure_factor_after` of 20 (a percentage typo) raises instead of silently inflating the benefit. Composition over duplication is what keeps the guardrails consistent. `risk_removed` gets its own variable because it is a concept worth naming: it is the annual value of the safeguard before cost, the number you compare against every competing quote. `net_benefit = risk_removed - safeguard_annual_cost` is the decision line. Positive: the safeguard pays for itself in expected-loss terms. Negative: you are buying something else — compliance, insurance terms, sleep — and should say so.

One honest limitation to state plainly: ALE is an *expected* value, an average over many years. It does not say you will lose $30,000 this year; it says a $120,000 loss every four years averages to that. For a small organisation, one incident can be existential even when the ALE looks manageable, which is why I always show SLE alongside ALE. Averages inform budgets; single-loss figures inform survival.

## `breakeven_aro` — answering "how likely must it be?"

```python
def breakeven_aro(asset_value: float, exposure_factor: float,
                  safeguard_annual_cost: float,
                  exposure_factor_after: float, aro_after: float) -> float:
    """The ARO at which the safeguard exactly pays for itself — useful
    when leadership asks 'how likely does this have to be to matter?'"""
    sle_before = single_loss_expectancy(asset_value, exposure_factor)
    ale_after = annualized_loss_expectancy(
        single_loss_expectancy(asset_value, exposure_factor_after), aro_after)
    if sle_before == 0:
        raise ValueError("SLE is zero; break-even ARO is undefined.")
    return (safeguard_annual_cost + ale_after) / sle_before
```

This is the formula I reach for when the argument stalls on probability. Leadership often cannot agree on ARO — "it has never happened to us" versus "it happened to the township one county over". Break-even ARO flips the question: given the cost and the residual risk, how often would the incident need to occur for the safeguard to pay for itself? The algebra is the net-benefit formula solved for ARO: set `(SLE × ARO − ALE_after) − cost = 0` and you get `ARO = (cost + ALE_after) / SLE`. If the answer comes out at 0.13 — roughly once every seven to eight years — the conversation changes from "will it happen?" to "do we believe it happens less often than that, given deepfakes up 165% and supplier-thread hijacks in the news every month?" That is a question a CFO can actually answer.

The guard clause matters: if `sle_before` is zero (asset value or exposure factor is zero), the division is undefined, and I raise a `ValueError` with an explanation instead of letting a bare `ZeroDivisionError` bubble up. Error messages are user interface; "SLE is zero; break-even ARO is undefined" tells the caller what to fix. Note I check after computing `ale_after` — either order works, but validating the divisor immediately before dividing keeps the check next to the operation it protects.

## `dental_practice_example` — the worked example, in code

```python
def dental_practice_example() -> SafeguardAnalysis:
    """The worked example from my Risk Management / ALE Math video:
    ransomware at an Esnak dental-practice client (illustrative figures).
    SLE $120,000 = $50k lost revenue + $35k rebuild + $20k legal/
    notification + $15k incident response."""
    return analyze_safeguard(
        asset_value=200_000, exposure_factor=0.60, aro=0.25,
        safeguard_annual_cost=12_000,
        exposure_factor_after=0.20, aro_after=0.10)
```

I keep the teaching example as a function so anyone can run it and see the known-good output — it doubles as a smoke test. The docstring breaks the $120,000 SLE into its parts ($50k lost revenue + $35k rebuild + $20k legal/notification + $15k incident response) because that decomposition is how you build an honest EF in practice: itemise what one incident actually costs, then divide by the asset value. Nobody can estimate "0.60" in the abstract; anybody can argue about whether legal would be $20k or $40k. Underscores in `200_000` are Python's digit separators — they change nothing at runtime and make large numbers readable at a glance, which matters when a misplaced zero changes a decision. The safeguard drops EF from 0.60 to 0.20 (backups and segmentation mean less is lost) and ARO from 0.25 to 0.10 (the incident succeeds less often), taking ALE from $30,000 to $4,000 a year: $26,000 of risk removed for $12,000, net benefit $14,000 a year, residual risk $4,000 a year.

## Try it

```python
from esnak_payment_fraud.ale_calculator import (
    analyze_safeguard, breakeven_aro, dental_practice_example,
)

print(dental_practice_example().summary())
print(breakeven_aro(200_000, 0.60, 12_000, 0.20, 0.10))  # 0.1333...
```

The summary prints the eight aligned lines ending in `Net benefit: $14,000/year (worth it)`, and the break-even ARO is about 0.13 — the safeguard pays for itself if the incident happens more often than roughly once every seven and a half years, well below the assumed once every four. Now price your own case: take a supplier bank-change fraud, set the asset value to the payment flow a diverted account could capture in a month, estimate EF and ARO before and after callback verification plus a freeze period, and put your safeguard cost in. Then argue with the inputs — that argument, with numbers attached, is the product.

## What to change for your organisation

- **Build EF from an itemised incident, not a gut feel.** List lost revenue, recovery, legal, notification, and the payment itself, as the example does. Document the line items next to the analysis so the next person can challenge them.
- **Source ARO from evidence.** Your own incident and near-miss history, your insurer's figures, and sector reporting. A near-miss — a fraudulent invoice caught at the last step — counts toward frequency; it was luck, not absence of risk.
- **Run sensitivity, not single points.** Call `analyze_safeguard` with pessimistic and optimistic EF/ARO pairs and present the range. If the safeguard is worth it across the whole range, the decision is easy; if it flips, `breakeven_aro` tells you exactly which assumption the decision hangs on.
- **Keep currency and period consistent.** Everything here is annual and in one currency. If a safeguard is a one-off purchase, amortise it over its useful life before passing `safeguard_annual_cost`, and include the staff time to operate it — a control nobody runs has an EF-after of whatever you wish, not what you get.
- **Revisit after incidents and near-misses.** An actual loss or a caught attempt is new data for ARO. Update the analysis and re-price the safeguard; risk math is a living estimate, not a one-time justification.
- **Remember what ALE cannot see.** It prices expected loss, not ruin, regulatory consequences, or trust. Pair it with the single-loss figure (SLE) and a plain statement of what one bad day would do to the organisation.

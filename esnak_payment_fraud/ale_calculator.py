"""Payment-fraud ALE (Annualized Loss Expectancy) calculator.

The quantitative risk math from CISSP Domain 1, applied to payment fraud:

    SLE = AV x EF          (single loss expectancy)
    ALE = SLE x ARO        (annualized loss expectancy)
    Net benefit = (ALE_before - ALE_after) - annual safeguard cost
    Residual risk = ALE_after

This is the same worked-example style as my Risk Management / ALE Math
video: an Esnak dental-practice client, asset value $200,000, exposure
factor 0.60, SLE $120,000, ARO 0.25, ALE $30,000/year; a $12,000/year
safeguard package drops ALE to $4,000 — net benefit $14,000/year,
residual risk $4,000/year. ``dental_practice_example()`` reproduces it.

Example:
    >>> result = analyze_safeguard(
    ...     asset_value=200_000, exposure_factor=0.60, aro=0.25,
    ...     safeguard_annual_cost=12_000,
    ...     exposure_factor_after=0.20, aro_after=0.10)
    >>> result.net_benefit
    14000.0
"""

from __future__ import annotations

from dataclasses import dataclass


def single_loss_expectancy(asset_value: float, exposure_factor: float) -> float:
    """SLE = AV x EF. Exposure factor is the fraction of value lost in
    one incident, between 0 and 1."""
    if asset_value < 0:
        raise ValueError("Asset value cannot be negative.")
    if not 0.0 <= exposure_factor <= 1.0:
        raise ValueError("Exposure factor must be between 0 and 1.")
    return asset_value * exposure_factor


def annualized_loss_expectancy(sle: float, aro: float) -> float:
    """ALE = SLE x ARO. ARO is how often the incident is expected per
    year (0.25 = once every four years)."""
    if aro < 0:
        raise ValueError("ARO cannot be negative.")
    return sle * aro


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

    @property
    def residual_risk(self) -> float:
        return self.ale_after

    @property
    def worth_it(self) -> bool:
        return self.net_benefit > 0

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


def dental_practice_example() -> SafeguardAnalysis:
    """The worked example from my Risk Management / ALE Math video:
    ransomware at an Esnak dental-practice client (illustrative figures).
    SLE $120,000 = $50k lost revenue + $35k rebuild + $20k legal/
    notification + $15k incident response."""
    return analyze_safeguard(
        asset_value=200_000, exposure_factor=0.60, aro=0.25,
        safeguard_annual_cost=12_000,
        exposure_factor_after=0.20, aro_after=0.10)

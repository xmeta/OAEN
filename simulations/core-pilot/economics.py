from __future__ import annotations

from dataclasses import dataclass, replace
import json
from typing import Iterable


@dataclass(frozen=True)
class Scenario:
    name: str
    external_customer_revenue: float
    circular_internal_revenue: float
    subsidy_inflow: float
    compute_cost: float
    verification_cost: float
    storage_cost: float
    payment_cost: float
    security_cost: float
    coordination_cost: float
    protocol_overhead: float
    task_utility: float
    refund_failure_rate: float


def ratio(numerator: float, denominator: float) -> float | None:
    if denominator <= 0:
        return None
    return numerator / denominator


def rounded_ratio(value: float | None) -> float | None:
    return None if value is None else round(value, 6)


def evaluate(s: Scenario) -> dict:
    total_cost = (
        s.compute_cost
        + s.verification_cost
        + s.storage_cost
        + s.payment_cost
        + s.security_cost
        + s.coordination_cost
        + s.protocol_overhead
    )
    finalized_revenue = (
        s.external_customer_revenue + s.circular_internal_revenue
    )
    activity_volume = finalized_revenue + s.subsidy_inflow

    external_ratio = ratio(s.external_customer_revenue, finalized_revenue)
    circular_ratio = ratio(s.circular_internal_revenue, finalized_revenue)
    subsidy_dependency = ratio(
        s.subsidy_inflow, s.external_customer_revenue + s.subsidy_inflow
    )

    # Subsidies and circular internal revenue are deliberately excluded.
    vev = s.external_customer_revenue - total_cost

    sustainability_pass = (
        vev > 0
        and external_ratio is not None
        and external_ratio >= 0.50
        and subsidy_dependency is not None
        and subsidy_dependency <= 0.25
    )
    welfare_pass = (
        s.task_utility >= 0.60
        and s.refund_failure_rate <= 0.10
    )
    integrity_pass = circular_ratio is not None and circular_ratio <= 0.25

    return {
        "scenario": s.name,
        "activity": {
            "gross_activity_volume": round(activity_volume, 6),
            "finalized_revenue": round(finalized_revenue, 6),
        },
        "economic_sustainability": {
            "verified_external_value": round(vev, 6),
            "external_revenue_ratio": rounded_ratio(external_ratio),
            "subsidy_dependency_ratio": rounded_ratio(subsidy_dependency),
            "pass": sustainability_pass,
        },
        "user_welfare": {
            "task_utility": round(s.task_utility, 6),
            "refund_failure_rate": round(
                s.refund_failure_rate, 6
            ),
            "pass": welfare_pass,
        },
        "market_integrity": {
            "circular_commerce_ratio": rounded_ratio(circular_ratio),
            "pass": integrity_pass,
        },
        "overall_pass": (
            sustainability_pass and welfare_pass and integrity_pass
        ),
    }


def scenarios() -> Iterable[Scenario]:
    baseline = Scenario(
        name="external-demand-baseline",
        external_customer_revenue=1_000,
        circular_internal_revenue=0,
        subsidy_inflow=0,
        compute_cost=350,
        verification_cost=80,
        storage_cost=20,
        payment_cost=20,
        security_cost=40,
        coordination_cost=30,
        protocol_overhead=60,
        task_utility=0.82,
        refund_failure_rate=0.03,
    )
    yield baseline
    yield replace(
        baseline,
        name="profitable-poor-service",
        task_utility=0.40,
        refund_failure_rate=0.18,
    )
    yield Scenario(
        name="closed-cycle-vanity-gmv",
        external_customer_revenue=50,
        circular_internal_revenue=950,
        subsidy_inflow=0,
        compute_cost=180,
        verification_cost=50,
        storage_cost=20,
        payment_cost=20,
        security_cost=30,
        coordination_cost=20,
        protocol_overhead=30,
        task_utility=0.70,
        refund_failure_rate=0.05,
    )
    yield Scenario(
        name="subsidy-farming",
        external_customer_revenue=100,
        circular_internal_revenue=900,
        subsidy_inflow=1_000,
        compute_cost=220,
        verification_cost=70,
        storage_cost=20,
        payment_cost=30,
        security_cost=40,
        coordination_cost=30,
        protocol_overhead=40,
        task_utility=0.55,
        refund_failure_rate=0.14,
    )


def evidence() -> dict:
    return {
        "schema": "oaen-core-economics-evidence/2",
        "policy": {
            "undefined_ratio": "null for nonpositive denominators. A required undefined ratio prevents a pass.",
            "overall_rule": (
                "economic_sustainability AND user_welfare "
                "AND market_integrity"
            ),
            "vev_excludes": [
                "subsidy_inflow",
                "circular_internal_revenue",
            ],
        },
        "scenarios": [evaluate(s) for s in scenarios()],
    }


if __name__ == "__main__":
    print(json.dumps(evidence(), indent=2, sort_keys=True))

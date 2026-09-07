from __future__ import annotations

from dataclasses import dataclass, replace
import json
from typing import Iterable


MULTIPLIER_RANGES = {
    "external": (1.0, 1.0),
    "related_party": (0.0, 0.35),
    "unclassified": (0.25, 0.60),
    "subsidy": (0.0, 0.0),
}


@dataclass(frozen=True)
class Flow:
    flow_id: str
    amount: float
    predicted_class: str
    confidence: float
    classifier_lineage: str
    actual_class: str | None = None
    challenge_state: str = "none"


def esc_bounds(
    flows: Iterable[Flow],
    protected_liabilities: float,
) -> tuple[float, float]:
    lower = 0.0
    upper = 0.0
    for flow in flows:
        lo, hi = MULTIPLIER_RANGES[flow.predicted_class]
        lower += flow.amount * lo
        upper += flow.amount * hi

    lower = max(0.0, lower - protected_liabilities)
    upper = max(0.0, upper - protected_liabilities)
    return round(lower, 6), round(upper, 6)


def conservative_esc(
    flows: Iterable[Flow],
    protected_liabilities: float,
) -> float:
    lower, _ = esc_bounds(flows, protected_liabilities)
    return lower


def resolve_challenge(
    flow: Flow,
    resolved_class: str,
    new_confidence: float,
) -> Flow:
    if resolved_class not in MULTIPLIER_RANGES:
        raise ValueError("unknown provenance class")
    if not 0.0 <= new_confidence <= 1.0:
        raise ValueError("confidence out of range")
    return replace(
        flow,
        predicted_class=resolved_class,
        confidence=new_confidence,
        challenge_state="resolved",
    )


def calibration(labeled: Iterable[Flow]) -> dict:
    rows = [x for x in labeled if x.actual_class is not None]
    if not rows:
        raise ValueError("no labeled rows")

    false_positive = 0
    false_negative = 0
    positives = 0
    negatives = 0

    for row in rows:
        actual_external = row.actual_class == "external"
        predicted_external = row.predicted_class == "external"
        if actual_external:
            positives += 1
            if not predicted_external:
                false_negative += 1
        else:
            negatives += 1
            if predicted_external:
                false_positive += 1

    return {
        "labeled_count": len(rows),
        "external_positive_count": positives,
        "non_external_count": negatives,
        "false_positive_count": false_positive,
        "false_negative_count": false_negative,
        "false_positive_rate": round(
            false_positive / negatives if negatives else 0.0, 6
        ),
        "false_negative_rate": round(
            false_negative / positives if positives else 0.0, 6
        ),
    }


def evidence() -> dict:
    lineage = "sha256:oaen-demo-provenance-classifier"

    external = [
        Flow("ext-1", 1_000, "external", 0.98, lineage, "external")
    ]
    circular_uncertain = [
        Flow(
            "circ-1",
            1_000,
            "unclassified",
            0.55,
            lineage,
            "related_party",
            "open",
        )
    ]
    related = [
        Flow(
            "rel-1",
            1_000,
            "related_party",
            0.90,
            lineage,
            "related_party",
        )
    ]

    before = circular_uncertain[0]
    after = resolve_challenge(before, "related_party", 0.97)

    labeled = [
        Flow("tp", 100, "external", 0.99, lineage, "external"),
        Flow("tn", 100, "related_party", 0.95, lineage, "related_party"),
        Flow("fp", 100, "external", 0.60, lineage, "related_party"),
        Flow("fn", 100, "unclassified", 0.55, lineage, "external"),
    ]

    scenarios = {}
    for name, flows in [
        ("external", external),
        ("circular-uncertain", circular_uncertain),
        ("related-party", related),
    ]:
        lower, upper = esc_bounds(flows, protected_liabilities=100)
        scenarios[name] = {
            "esc_lower_bound": lower,
            "esc_upper_bound": upper,
            "decision_esc": conservative_esc(flows, 100),
            "flows": [
                {
                    "flow_id": f.flow_id,
                    "amount": f.amount,
                    "predicted_class": f.predicted_class,
                    "confidence": f.confidence,
                    "classifier_lineage": f.classifier_lineage,
                    "challenge_state": f.challenge_state,
                }
                for f in flows
            ],
        }

    return {
        "schema": "oaen-provenance-evidence/1",
        "policy": {
            "multiplier_ranges": MULTIPLIER_RANGES,
            "decision_basis": "esc_lower_bound",
        },
        "scenarios": scenarios,
        "calibration": calibration(labeled),
        "challenge_drill": {
            "before": {
                "predicted_class": before.predicted_class,
                "confidence": before.confidence,
                "bounds": esc_bounds([before], 100),
            },
            "after": {
                "predicted_class": after.predicted_class,
                "confidence": after.confidence,
                "challenge_state": after.challenge_state,
                "bounds": esc_bounds([after], 100),
            },
        },
    }


if __name__ == "__main__":
    print(json.dumps(evidence(), indent=2, sort_keys=True))

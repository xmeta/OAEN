from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Iterable


@dataclass(frozen=True)
class Provider:
    provider_id: str
    failure_domain: str
    priority: int
    available: bool = True


@dataclass(frozen=True)
class Attempt:
    provider_id: str
    failure_domain: str
    outcome: str


def audit_failure_domains(providers: Iterable[Provider]) -> dict:
    rows = list(providers)
    if not rows:
        return {
            "provider_count": 0,
            "domain_count": 0,
            "domain_shares": {},
            "herfindahl_index": 0.0,
            "single_failure_domain": True,
            "provider_to_domain": {},
        }

    counts: dict[str, int] = {}
    mapping: dict[str, str] = {}
    for p in rows:
        counts[p.failure_domain] = counts.get(p.failure_domain, 0) + 1
        mapping[p.provider_id] = p.failure_domain

    n = len(rows)
    shares = {
        domain: count / n
        for domain, count in sorted(counts.items())
    }
    hhi = sum(share * share for share in shares.values())

    return {
        "provider_count": n,
        "domain_count": len(counts),
        "domain_shares": {
            k: round(v, 6) for k, v in shares.items()
        },
        "herfindahl_index": round(hhi, 6),
        "single_failure_domain": len(counts) == 1,
        "provider_to_domain": mapping,
    }


def execute_with_failover(
    providers: Iterable[Provider],
    failed_domains: set[str],
    action_id: str,
    committed_actions: set[str],
) -> dict:
    attempts: list[Attempt] = []
    committed_before = action_id in committed_actions

    ordered = sorted(providers, key=lambda p: (p.priority, p.provider_id))
    selected: Provider | None = None

    for provider in ordered:
        if (
            not provider.available
            or provider.failure_domain in failed_domains
        ):
            attempts.append(
                Attempt(
                    provider.provider_id,
                    provider.failure_domain,
                    "unavailable",
                )
            )
            continue

        selected = provider
        attempts.append(
            Attempt(
                provider.provider_id,
                provider.failure_domain,
                "selected",
            )
        )
        break

    if selected is None:
        return {
            "action_id": action_id,
            "status": "unavailable",
            "selected_provider": None,
            "attempts": [a.__dict__ for a in attempts],
            "duplicate_irreversible_actions": 0,
            "committed_now": False,
        }

    if committed_before:
        return {
            "action_id": action_id,
            "status": "idempotent-replay",
            "selected_provider": selected.provider_id,
            "attempts": [a.__dict__ for a in attempts],
            "duplicate_irreversible_actions": 0,
            "committed_now": False,
        }

    committed_actions.add(action_id)
    return {
        "action_id": action_id,
        "status": "committed",
        "selected_provider": selected.provider_id,
        "attempts": [a.__dict__ for a in attempts],
        "duplicate_irreversible_actions": 0,
        "committed_now": True,
    }


def evidence() -> dict:
    diverse = [
        Provider("p-a1", "cloud-a/region-1", 10),
        Provider("p-a2", "cloud-a/region-1", 20),
        Provider("p-b1", "cloud-b/region-9", 30),
    ]
    concentrated = [
        Provider("p-a1", "cloud-a/region-1", 10),
        Provider("p-a2", "cloud-a/region-1", 20),
        Provider("p-a3", "cloud-a/region-1", 30),
    ]

    committed: set[str] = set()
    independent = execute_with_failover(
        diverse,
        {"cloud-a/region-1"},
        "payment-001",
        committed,
    )
    replay = execute_with_failover(
        diverse,
        set(),
        "payment-001",
        committed,
    )
    correlated_survives = execute_with_failover(
        diverse,
        {"cloud-a/region-1"},
        "task-002",
        set(),
    )
    correlated_total_failure = execute_with_failover(
        concentrated,
        {"cloud-a/region-1"},
        "task-003",
        set(),
    )

    return {
        "schema": "oaen-resilience-evidence/1",
        "audits": {
            "diverse": audit_failure_domains(diverse),
            "concentrated": audit_failure_domains(concentrated),
        },
        "chaos": {
            "independent_failover": independent,
            "idempotent_replay": replay,
            "correlated_domain_survival": correlated_survives,
            "single_domain_total_failure": correlated_total_failure,
        },
        "gate_policy": {
            "duplicate_irreversible_actions_must_equal": 0,
            "single_failure_domain_is_blocking_risk": True,
        },
    }


if __name__ == "__main__":
    print(json.dumps(evidence(), indent=2, sort_keys=True))

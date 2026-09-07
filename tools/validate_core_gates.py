#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
STATUS_FILE = ROOT / "gates" / "core-pilot" / "status.json"
EXPECTED_GATES = {f"C{i}" for i in range(1, 16)}
ALLOWED_STATUSES = {
    "COMPLETE",
    "PARTIAL",
    "PENDING_EXTERNAL",
    "BLOCKED",
    "NOT_READY",
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_status(data: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    gates = data.get("gates", {})
    present = set(gates)

    missing = sorted(EXPECTED_GATES - present)
    extra = sorted(present - EXPECTED_GATES)
    if missing:
        errors.append(f"missing gates: {missing}")
    if extra:
        errors.append(f"unexpected gates: {extra}")

    for gate_id in sorted(EXPECTED_GATES):
        gate = gates.get(gate_id)
        if not isinstance(gate, dict):
            continue

        status = gate.get("status")
        if status not in ALLOWED_STATUSES:
            errors.append(
                f"{gate_id}: invalid status {status!r}"
            )
            continue

        evidence = gate.get("evidence", [])
        if status == "COMPLETE" and not evidence:
            errors.append(
                f"{gate_id}: COMPLETE requires evidence"
            )

    c10_prerequisites = [
        gate for gate in sorted(EXPECTED_GATES)
        if gate != "C10"
    ]
    blockers = [
        gate
        for gate in c10_prerequisites
        if gates.get(gate, {}).get("status") != "COMPLETE"
    ]

    if gates.get("C10", {}).get("status") == "COMPLETE" and blockers:
        errors.append(
            "C10 cannot be COMPLETE while blockers remain: "
            + ", ".join(blockers)
        )

    return errors, blockers


def validate_external_evidence(
    path: Path,
    gate_id: str,
) -> list[str]:
    errors: list[str] = []
    data = load_json(path)

    if gate_id == "C4" and data.get("status") == "COMPLETE":
        target = data.get("target", {})
        auditor = data.get("auditor", {})
        findings = data.get("findings", {})
        required = {
            "target.commit": target.get("commit"),
            "auditor.name_or_org": auditor.get("name_or_org"),
            "auditor.independence_statement": (
                auditor.get("independence_statement")
            ),
            "report_ref": data.get("report_ref"),
            "threat_model_ref": data.get("threat_model_ref"),
        }
        for name, value in required.items():
            if not value:
                errors.append(f"C4 complete evidence missing {name}")
        if findings.get("critical_open") != 0:
            errors.append("C4 critical_open must equal 0")
        if findings.get("high_open") != 0:
            errors.append("C4 high_open must equal 0")

    if gate_id == "C9" and data.get("status") == "COMPLETE":
        required = {
            "jurisdiction": data.get("jurisdiction"),
            "deployment_entity": data.get("deployment_entity"),
            "reviewer.name_or_org": (
                data.get("reviewer", {}).get("name_or_org")
            ),
            "review_ref": data.get("review_ref"),
        }
        for name, value in required.items():
            if not value:
                errors.append(f"C9 complete evidence missing {name}")
        if data.get("deployment_disposition") not in {
            "APPROVED",
            "APPROVED_WITH_CONDITIONS",
        }:
            errors.append(
                "C9 deployment disposition is not approval"
            )

    if gate_id == "C10" and data.get("status") == "COMPLETE":
        caps = data.get("caps", {})
        for name in (
            "total_value",
            "per_action",
            "per_day",
            "max_customers",
        ):
            value = caps.get(name)
            if not isinstance(value, (int, float)) or value <= 0:
                errors.append(f"C10 invalid positive cap: {name}")
        if not data.get("safe_halt_tested"):
            errors.append("C10 safe_halt_tested must be true")
        if not data.get("rollback_tested"):
            errors.append("C10 rollback_tested must be true")
        if not data.get("paid_task_settlement_trace_ref"):
            errors.append("C10 missing settlement trace")
        if not data.get("incident_log_ref"):
            errors.append("C10 missing incident log")
        if data.get("cap_bypass_events") != 0:
            errors.append("C10 cap_bypass_events must equal 0")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--require-launch-ready",
        action="store_true",
    )
    args = parser.parse_args()

    data = load_json(STATUS_FILE)
    errors, blockers = validate_status(data)

    result = {
        "ok": not errors,
        "c10_launch_allowed": not blockers and not errors,
        "c10_blockers": blockers,
        "errors": errors,
    }
    print(json.dumps(result, indent=2))

    if errors:
        return 1
    if args.require_launch_ready and blockers:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = ROOT / "tools" / "validate_core_gates.py"
DEFAULT_OUTPUT = (
    ROOT / "evidence" / "core-pilot" / "c10-preflight.json"
)


def load_validator():
    spec = importlib.util.spec_from_file_location(
        "oaen_gate_validator_c10",
        VALIDATOR_PATH,
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


validator = load_validator()


def build_preflight() -> dict:
    status = validator.load_json(validator.STATUS_FILE)
    errors, blockers = validator.validate_status(status)

    prerequisite_ids = [
        gate_id
        for gate_id in sorted(
            validator.EXPECTED_GATES,
            key=validator.gate_sort_key,
        )
        if gate_id != "C10"
    ]

    gate_bindings = {}
    for gate_id in prerequisite_ids:
        gate = status["gates"][gate_id]
        evidence_hashes = {}
        for path in validator.evidence_paths(gate):
            if path.exists():
                evidence_hashes[
                    path.relative_to(ROOT).as_posix()
                ] = validator.sha256_file(path)
        gate_bindings[gate_id] = {
            "status": gate.get("status"),
            "evidence_hashes": evidence_hashes,
        }

    if errors:
        preflight_status = "INVALID"
    elif blockers:
        preflight_status = "BLOCKED"
    else:
        preflight_status = "READY"

    return {
        "schema": "oaen-c10-preflight/1",
        "status": preflight_status,
        "launch_allowed": preflight_status == "READY",
        "production_action_executed": False,
        "status_file": {
            "ref": validator.STATUS_FILE.relative_to(ROOT).as_posix(),
            "sha256": validator.sha256_file(
                validator.STATUS_FILE
            ),
        },
        "prerequisite_gate_ids": prerequisite_ids,
        "blockers": blockers,
        "validator_errors": errors,
        "gate_bindings": gate_bindings,
        "scope_note": (
            "Preflight validates readiness only. It does not "
            "authorize or execute production actions."
        ),
    }


def validate_snapshot(data: dict) -> list[str]:
    errors = validator.validate_preflight_bindings(data)
    # Validate prerequisites themselves; C10 completion is a later lifecycle step.
    current = validator.load_json(validator.STATUS_FILE)
    prerequisites = {**current, "gates": {**current.get("gates", {})}}
    prerequisites["gates"]["C10"] = {
        **prerequisites["gates"].get("C10", {}), "status": "BLOCKED"
    }
    current_errors, blockers = validator.validate_status(prerequisites)
    expected_status = "INVALID" if current_errors else ("BLOCKED" if blockers else "READY")
    if data.get("status") != expected_status:
        errors.append("C10 snapshot readiness differs from current prerequisite validation")
    if data.get("launch_allowed") is not (expected_status == "READY"):
        errors.append("C10 snapshot launch_allowed differs from current prerequisite validation")
    if data.get("blockers") != blockers or data.get("validator_errors") != current_errors:
        errors.append("C10 snapshot validation result differs from current prerequisites")
    if data.get("schema") != "oaen-c10-preflight/1":
        errors.append("unexpected C10 preflight schema")

    gate_ids = data.get("prerequisite_gate_ids")
    expected_ids = [
        gate_id
        for gate_id in sorted(
            validator.EXPECTED_GATES,
            key=validator.gate_sort_key,
        )
        if gate_id != "C10"
    ]
    if gate_ids != expected_ids:
        errors.append("C10 preflight prerequisite gate set mismatch")

    gate_bindings = data.get("gate_bindings")
    if not isinstance(gate_bindings, dict):
        errors.append("C10 preflight gate_bindings must be object")
        return errors

    for gate_id in expected_ids:
        binding = gate_bindings.get(gate_id)
        if not isinstance(binding, dict):
            errors.append(
                f"C10 preflight missing binding for {gate_id}"
            )
            continue

        if data.get("launch_allowed"):
            if binding.get("status") != "COMPLETE":
                errors.append(
                    f"C10 ready snapshot has incomplete {gate_id}"
                )

        hashes = binding.get("evidence_hashes", {})
        if not isinstance(hashes, dict):
            errors.append(
                f"C10 evidence hashes invalid for {gate_id}"
            )
            continue
        if data.get("launch_allowed") and not hashes:
            errors.append(
                f"C10 ready snapshot lacks evidence hashes for {gate_id}"
            )

        for ref, expected_hash in hashes.items():
            path = ROOT / ref
            if not path.exists():
                errors.append(
                    f"C10 bound evidence missing: {ref}"
                )
                continue
            actual_hash = validator.sha256_file(path)
            if actual_hash != expected_hash:
                errors.append(
                    f"C10 bound evidence changed: {ref}"
                )

    if data.get("production_action_executed") is not False:
        errors.append(
            "C10 preflight must not execute production actions"
        )

    if data.get("launch_allowed"):
        if data.get("status") != "READY":
            errors.append(
                "C10 launch_allowed requires READY status"
            )
        if data.get("blockers"):
            errors.append(
                "C10 ready snapshot contains blockers"
            )
        if data.get("validator_errors"):
            errors.append(
                "C10 ready snapshot contains validator errors"
            )
    else:
        if data.get("status") not in {"BLOCKED", "INVALID"}:
            errors.append(
                "C10 blocked snapshot has invalid status"
            )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
    )
    parser.add_argument(
        "--require-ready",
        action="store_true",
    )
    parser.add_argument(
        "--validate-only",
        type=Path,
    )
    args = parser.parse_args()

    if args.validate_only:
        data = json.loads(
            args.validate_only.read_text(encoding="utf-8")
        )
        errors = validate_snapshot(data)
        print(
            json.dumps(
                {"ok": not errors, "errors": errors},
                indent=2,
            )
        )
        return 0 if not errors else 1

    data = build_preflight()
    snapshot_errors = validate_snapshot(data)
    if snapshot_errors:
        data["snapshot_errors"] = snapshot_errors

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(data, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps(data, indent=2, sort_keys=True))

    if snapshot_errors:
        return 1
    if args.require_ready and not data["launch_allowed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

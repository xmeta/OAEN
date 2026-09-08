import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools" / "c10_preflight.py"
SPEC = importlib.util.spec_from_file_location(
    "oaen_c10_preflight",
    MODULE,
)
preflight = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = preflight
assert SPEC.loader is not None
SPEC.loader.exec_module(preflight)


class C10PreflightTests(unittest.TestCase):
    def committed(self):
        return json.loads(
            (
                ROOT
                / "evidence"
                / "core-pilot"
                / "c10-preflight.json"
            ).read_text(encoding="utf-8")
        )

    def test_current_preflight_requires_external_and_deployment_evidence(self):
        data = preflight.build_preflight()
        self.assertEqual(data["status"], "BLOCKED")
        self.assertFalse(data["launch_allowed"])
        self.assertEqual(data["blockers"], ["C4", "C6", "C7", "C8", "C9", "C11", "C13", "C15"])
        self.assertEqual(data["validator_errors"], [])
        self.assertFalse(data["production_action_executed"])

    def test_committed_preflight_snapshot_validates(self):
        self.assertEqual(
            preflight.validate_snapshot(self.committed()),
            [],
        )

    def test_bound_evidence_tamper_is_detected(self):
        data = copy.deepcopy(self.committed())
        hashes = data["gate_bindings"]["C1"][
            "evidence_hashes"
        ]
        ref = next(iter(hashes))
        hashes[ref] = "0" * 64

        errors = preflight.validate_snapshot(data)
        self.assertIn(
            f"C10 bound evidence changed: {ref}",
            errors,
        )

    def test_false_ready_snapshot_is_rejected(self):
        data = copy.deepcopy(self.committed())
        data["status"] = "READY"
        data["launch_allowed"] = True
        data["blockers"] = []
        data["validator_errors"] = []

        errors = preflight.validate_snapshot(data)
        self.assertIn(
            "C10 ready snapshot has incomplete C4",
            errors,
        )
        self.assertIn(
            "C10 ready snapshot has incomplete C9",
            errors,
        )

    def test_preflight_cannot_claim_production_execution(self):
        data = copy.deepcopy(self.committed())
        data["production_action_executed"] = True

        errors = preflight.validate_snapshot(data)
        self.assertIn(
            "C10 preflight must not execute production actions",
            errors,
        )


if __name__ == "__main__":
    unittest.main()

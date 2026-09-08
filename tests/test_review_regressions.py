"""Reproductions for readiness and evidence binding defects."""
import unittest
from unittest.mock import patch
from test_c10_preflight import preflight
import test_gate_validator as gate_tests
validator = gate_tests.validator

class ReviewRegressions(unittest.TestCase):
    def setUp(self):
        self.fixtures = gate_tests.GateValidatorTests()

    def test_fabricated_ready_snapshot_cannot_override_current_blockers(self):
        snapshot = preflight.build_preflight()
        snapshot.update(status="READY", launch_allowed=True, blockers=[], validator_errors=[])
        for binding in snapshot["gate_bindings"].values():
            binding["status"] = "COMPLETE"
        self.assertTrue(preflight.validate_snapshot(snapshot))

    def test_snapshot_status_hash_is_checked(self):
        snapshot = preflight.build_preflight()
        snapshot["status_file"]["sha256"] = "0" * 64
        self.assertTrue(preflight.validate_snapshot(snapshot))

    def test_snapshot_cannot_omit_bound_evidence(self):
        snapshot = preflight.build_preflight()
        snapshot["gate_bindings"]["C1"]["evidence_hashes"] = {}
        self.assertTrue(preflight.validate_snapshot(snapshot))

    def test_arbitrary_hex_commit_does_not_satisfy_c4(self):
        evidence = self.fixtures.valid_c4_evidence()
        evidence["target"]["commit"] = "0" * 40
        self.assertTrue(self.fixtures.validate_temp_c4(evidence))

    def test_arbitrary_hex_commit_does_not_satisfy_c9(self):
        evidence = self.fixtures.valid_c9_evidence()
        evidence["reviewed_scope"]["architecture_commit"] = "0" * 40
        self.assertTrue(self.fixtures.validate_temp_c9(evidence))

    def test_c4_actual_source_change_invalidates_old_audit(self):
        evidence = self.fixtures.valid_c4_evidence()
        original = validator.sha256_file
        def changed(path):
            if path.name == "OAENPolicyVault.sol":
                return "0" * 64
            return original(path)
        with patch.object(validator, "sha256_file", side_effect=changed):
            self.assertTrue(self.fixtures.validate_temp_c4(evidence))

    def test_non_object_legal_domain_is_rejected(self):
        evidence = self.fixtures.valid_c9_evidence()
        evidence["review_domains"]["data_privacy"] = "CLEARED"
        self.assertTrue(self.fixtures.validate_temp_c9(evidence))

    def test_non_finite_pilot_caps_are_rejected(self):
        for amount in (float("nan"), float("inf")):
            with self.subTest(amount=amount):
                evidence = self.fixtures.c10_complete_fixture()
                evidence["caps"]["total_value"] = amount
                errors = self.fixtures.validate_temp_c10(evidence)
                self.assertIn("C10 invalid positive cap: total_value", errors)

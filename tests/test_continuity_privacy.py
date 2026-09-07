import importlib.util
from pathlib import Path
import sys
import unittest


MODULE = (
    Path(__file__).resolve().parents[1]
    / "simulations"
    / "core-pilot"
    / "continuity_privacy.py"
)
SPEC = importlib.util.spec_from_file_location(
    "oaen_continuity_privacy",
    MODULE,
)
cp = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = cp
assert SPEC.loader is not None
SPEC.loader.exec_module(cp)


class ContinuityPrivacyGateTests(unittest.TestCase):
    def test_checkpoint_restore_and_tamper_detection(self):
        checkpoint = cp.Checkpoint.create(
            1,
            {"cursor": 4, "state": "ok"},
            None,
        )
        self.assertEqual(
            cp.restore_checkpoint(checkpoint),
            {"cursor": 4, "state": "ok"},
        )

        tampered = cp.Checkpoint(
            version=checkpoint.version,
            state={"cursor": 999, "state": "tampered"},
            previous_hash=checkpoint.previous_hash,
            state_hash=checkpoint.state_hash,
        )
        with self.assertRaises(ValueError):
            cp.restore_checkpoint(tampered)

    def test_rollback_returns_known_prior_state(self):
        c1 = cp.Checkpoint.create(1, {"cursor": 1}, None)
        c2 = cp.Checkpoint.create(2, {"cursor": 2}, c1.state_hash)
        self.assertEqual(
            cp.rollback_to([c1, c2], 1),
            {"cursor": 1},
        )

    def qualification(self):
        return cp.DCAQualification(
            agent_root_id="root-1",
            service_id="service-1",
            runtime_id="runtime-dca-1",
            model_id="model-dca-1",
            allowed_capabilities=frozenset(
                {"read", "analyze"}
            ),
            valid_until_epoch=100,
            privacy_pass=True,
        )

    def test_dca_scope_is_enforced(self):
        q = self.qualification()
        activation = cp.activate_dca(
            q,
            now_epoch=50,
            requested_capabilities={"read"},
            artifact_signature_valid=True,
        )
        self.assertEqual(
            activation["continuity_mode"],
            "DISTILLED",
        )
        self.assertEqual(
            activation["agent_root_id"],
            "root-1",
        )
        self.assertNotEqual(
            activation["agent_root_id"],
            activation["runtime_id"],
        )
        self.assertNotEqual(
            activation["runtime_id"],
            activation["model_id"],
        )

        with self.assertRaises(ValueError):
            cp.activate_dca(
                q,
                now_epoch=50,
                requested_capabilities={"wallet.write"},
                artifact_signature_valid=True,
            )

    def test_expired_or_privacy_failed_dca_is_blocked(self):
        q = self.qualification()
        with self.assertRaises(ValueError):
            cp.activate_dca(
                q,
                now_epoch=101,
                requested_capabilities={"read"},
                artifact_signature_valid=True,
            )

        failed = cp.DCAQualification(
            **{
                **q.__dict__,
                "privacy_pass": False,
            }
        )
        with self.assertRaises(ValueError):
            cp.activate_dca(
                failed,
                now_epoch=50,
                requested_capabilities={"read"},
                artifact_signature_valid=True,
            )

    def test_receipt_public_layer_excludes_sensitive_metadata(self):
        private = {
            "customer_id": "alice",
            "task_domain": "secret-domain",
            "payment_detail": "raw-payment",
            "dependency_topology": ["a", "b"],
        }
        receipt = cp.make_receipt(
            "Paid Work Receipt",
            "settlement-1",
            "verified",
            10,
            "lineage-1",
            private,
        )

        public_keys = set(receipt["public"])
        self.assertFalse(
            public_keys.intersection(
                cp.SENSITIVE_RECEIPT_FIELDS
            )
        )
        self.assertNotIn(
            "alice",
            str(receipt["public"]),
        )
        self.assertNotIn(
            "secret-domain",
            str(receipt["public"]),
        )
        self.assertTrue(
            cp.verify_private_payload(
                receipt["public"],
                private,
            )
        )

    def test_selective_disclosure_does_not_expand_requested_fields(self):
        private = {
            "customer_id": "alice",
            "utility_evidence": {"score": 1},
            "dependency_topology": ["a", "b"],
        }
        disclosed = cp.selective_disclosure(
            private,
            {"utility_evidence"},
        )
        self.assertEqual(
            disclosed,
            {"utility_evidence": {"score": 1}},
        )

    def test_retention_policy_marks_payload_for_deletion(self):
        self.assertEqual(
            cp.retention_state(100, 119, 20),
            "RETAIN_ENCRYPTED",
        )
        self.assertEqual(
            cp.retention_state(100, 120, 20),
            "DELETE",
        )


if __name__ == "__main__":
    unittest.main()

import importlib.util
from pathlib import Path
import sys
import unittest


MODULE = (
    Path(__file__).resolve().parents[1]
    / "simulations"
    / "core-pilot"
    / "provenance.py"
)
SPEC = importlib.util.spec_from_file_location("oaen_provenance", MODULE)
provenance = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = provenance
assert SPEC.loader is not None
SPEC.loader.exec_module(provenance)


class ProvenanceGateTests(unittest.TestCase):
    def test_external_flow_has_full_eligibility_before_liabilities(self):
        flow = provenance.Flow(
            "x",
            1_000,
            "external",
            0.99,
            "sha256:test",
            "external",
        )
        self.assertEqual(
            provenance.esc_bounds([flow], 100),
            (900.0, 900.0),
        )

    def test_uncertain_circular_flow_cannot_mint_unrestricted_runway(self):
        flow = provenance.Flow(
            "x",
            1_000,
            "unclassified",
            0.50,
            "sha256:test",
            "related_party",
        )
        lower, upper = provenance.esc_bounds([flow], 100)
        self.assertEqual(lower, 150.0)
        self.assertEqual(upper, 500.0)
        self.assertLess(upper, 900.0)

    def test_related_party_flow_is_harshly_discounted(self):
        flow = provenance.Flow(
            "x",
            1_000,
            "related_party",
            0.95,
            "sha256:test",
            "related_party",
        )
        self.assertEqual(
            provenance.esc_bounds([flow], 100),
            (0.0, 250.0),
        )

    def test_conservative_decision_uses_lower_bound(self):
        flow = provenance.Flow(
            "x",
            1_000,
            "unclassified",
            0.50,
            "sha256:test",
        )
        lower, _ = provenance.esc_bounds([flow], 100)
        self.assertEqual(
            provenance.conservative_esc([flow], 100),
            lower,
        )

    def test_calibration_records_false_positive_and_negative(self):
        report = provenance.evidence()["calibration"]
        self.assertEqual(report["false_positive_count"], 1)
        self.assertEqual(report["false_negative_count"], 1)
        self.assertGreater(report["false_positive_rate"], 0)
        self.assertGreater(report["false_negative_rate"], 0)

    def test_challenge_resolution_updates_class_and_bounds(self):
        drill = provenance.evidence()["challenge_drill"]
        self.assertEqual(
            drill["before"]["predicted_class"],
            "unclassified",
        )
        self.assertEqual(
            drill["after"]["predicted_class"],
            "related_party",
        )
        self.assertEqual(
            drill["after"]["challenge_state"],
            "resolved",
        )
        self.assertLessEqual(
            drill["after"]["bounds"][1],
            drill["before"]["bounds"][1],
        )


if __name__ == "__main__":
    unittest.main()

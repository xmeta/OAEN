import importlib.util
from pathlib import Path
import sys
import unittest


MODULE = (
    Path(__file__).resolve().parents[1]
    / "simulations"
    / "core-pilot"
    / "economics.py"
)
SPEC = importlib.util.spec_from_file_location("oaen_economics", MODULE)
economics = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = economics
assert SPEC.loader is not None
SPEC.loader.exec_module(economics)


class EconomicsGateTests(unittest.TestCase):
    def reports(self):
        return {
            item["scenario"]: item
            for item in economics.evidence()["scenarios"]
        }

    def test_external_demand_baseline_passes(self):
        report = self.reports()["external-demand-baseline"]
        self.assertTrue(report["overall_pass"])
        self.assertGreater(
            report["economic_sustainability"][
                "verified_external_value"
            ],
            0,
        )

    def test_closed_cycle_fails_despite_same_revenue_scale(self):
        reports = self.reports()
        baseline = reports["external-demand-baseline"]
        closed = reports["closed-cycle-vanity-gmv"]

        self.assertEqual(
            baseline["activity"]["finalized_revenue"],
            closed["activity"]["finalized_revenue"],
        )
        self.assertFalse(closed["overall_pass"])
        self.assertGreater(
            closed["market_integrity"]["circular_commerce_ratio"],
            0.90,
        )

    def test_subsidy_farming_fails_despite_higher_activity(self):
        reports = self.reports()
        baseline = reports["external-demand-baseline"]
        farm = reports["subsidy-farming"]

        self.assertGreater(
            farm["activity"]["gross_activity_volume"],
            baseline["activity"]["gross_activity_volume"],
        )
        self.assertFalse(farm["overall_pass"])
        self.assertGreater(
            farm["economic_sustainability"][
                "subsidy_dependency_ratio"
            ],
            0.80,
        )

    def test_vev_excludes_subsidy_and_circular_revenue(self):
        report = self.reports()["subsidy-farming"]
        self.assertLess(
            report["economic_sustainability"][
                "verified_external_value"
            ],
            0,
        )

    def test_success_is_not_declared_from_activity_alone(self):
        for report in self.reports().values():
            expected = (
                report["economic_sustainability"]["pass"]
                and report["user_welfare"]["pass"]
                and report["market_integrity"]["pass"]
            )
            self.assertEqual(report["overall_pass"], expected)


if __name__ == "__main__":
    unittest.main()

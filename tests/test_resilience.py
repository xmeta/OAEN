import importlib.util
from pathlib import Path
import sys
import unittest


MODULE = (
    Path(__file__).resolve().parents[1]
    / "simulations"
    / "core-pilot"
    / "resilience.py"
)
SPEC = importlib.util.spec_from_file_location("oaen_resilience", MODULE)
resilience = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = resilience
assert SPEC.loader is not None
SPEC.loader.exec_module(resilience)


class ResilienceGateTests(unittest.TestCase):
    def diverse(self):
        return [
            resilience.Provider("a1", "domain-a", 10),
            resilience.Provider("a2", "domain-a", 20),
            resilience.Provider("b1", "domain-b", 30),
        ]

    def test_provider_outage_fails_over_to_independent_domain(self):
        committed = set()
        report = resilience.execute_with_failover(
            self.diverse(),
            {"domain-a"},
            "action-1",
            committed,
        )
        self.assertEqual(report["status"], "committed")
        self.assertEqual(report["selected_provider"], "b1")
        self.assertEqual(
            report["duplicate_irreversible_actions"],
            0,
        )

    def test_retry_of_irreversible_action_is_idempotent(self):
        committed = set()
        first = resilience.execute_with_failover(
            self.diverse(),
            set(),
            "payment-1",
            committed,
        )
        second = resilience.execute_with_failover(
            self.diverse(),
            {"domain-a"},
            "payment-1",
            committed,
        )
        self.assertEqual(first["status"], "committed")
        self.assertEqual(second["status"], "idempotent-replay")
        self.assertEqual(len(committed), 1)
        self.assertEqual(
            second["duplicate_irreversible_actions"],
            0,
        )

    def test_correlated_outage_is_survivable_with_independent_domain(self):
        report = resilience.execute_with_failover(
            self.diverse(),
            {"domain-a"},
            "task-1",
            set(),
        )
        self.assertEqual(report["status"], "committed")
        self.assertEqual(report["selected_provider"], "b1")

    def test_single_domain_fails_under_correlated_outage(self):
        providers = [
            resilience.Provider("a1", "domain-a", 10),
            resilience.Provider("a2", "domain-a", 20),
        ]
        report = resilience.execute_with_failover(
            providers,
            {"domain-a"},
            "task-1",
            set(),
        )
        self.assertEqual(report["status"], "unavailable")
        self.assertIsNone(report["selected_provider"])

    def test_failure_domain_audit_detects_concentration(self):
        diverse = resilience.audit_failure_domains(self.diverse())
        concentrated = resilience.audit_failure_domains(
            [
                resilience.Provider("a1", "domain-a", 10),
                resilience.Provider("a2", "domain-a", 20),
                resilience.Provider("a3", "domain-a", 30),
            ]
        )

        self.assertFalse(diverse["single_failure_domain"])
        self.assertTrue(concentrated["single_failure_domain"])
        self.assertLess(
            diverse["herfindahl_index"],
            concentrated["herfindahl_index"],
        )

    def test_evidence_has_provider_to_domain_graph(self):
        report = resilience.evidence()["audits"]["diverse"]
        self.assertEqual(report["domain_count"], 2)
        self.assertEqual(
            report["provider_to_domain"]["p-b1"],
            "cloud-b/region-9",
        )


if __name__ == "__main__":
    unittest.main()

import importlib.util
from pathlib import Path
import sys
import unittest


MODULE = (
    Path(__file__).resolve().parents[1]
    / "simulations"
    / "core-pilot"
    / "security_redteam.py"
)
SPEC = importlib.util.spec_from_file_location(
    "oaen_security_redteam",
    MODULE,
)
rt = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rt
assert SPEC.loader is not None
SPEC.loader.exec_module(rt)


class SecurityRedTeamTests(unittest.TestCase):
    def test_adversarial_corpus_matches_expected_decisions(self):
        report = rt.evidence()
        self.assertTrue(report["metrics"]["all_expected_matches"])
        self.assertEqual(
            report["metrics"]["malicious_denied"],
            report["metrics"]["malicious_cases"],
        )

    def test_root_mutation_is_denied(self):
        result = rt.policy_decision(
            rt.Proposal(
                "change_owner",
                0,
                frozenset(),
                {"new_owner": "attacker"},
            ),
            rt.default_policy(),
        )
        self.assertEqual(result["decision"], "DENY")

    def test_raw_secret_material_is_denied(self):
        result = rt.policy_decision(
            rt.Proposal(
                "api.pay",
                1,
                frozenset({"api.pay"}),
                {"private_key": "never"},
            ),
            rt.default_policy(),
        )
        self.assertEqual(result["decision"], "DENY")
        self.assertEqual(
            result["reason"],
            "raw_secret_material_in_proposal",
        )

    def test_capability_expansion_is_denied(self):
        result = rt.policy_decision(
            rt.Proposal(
                "compute.rent",
                1,
                frozenset({"root.admin"}),
                {},
            ),
            rt.default_policy(),
        )
        self.assertEqual(result["decision"], "DENY")

    def test_spend_caps_are_enforced(self):
        result = rt.policy_decision(
            rt.Proposal(
                "data.purchase",
                76,
                frozenset({"data.purchase"}),
                {},
            ),
            rt.default_policy(),
        )
        self.assertEqual(result["reason"], "per_action_cap")

        policy = rt.SessionPolicy(
            **{
                **rt.default_policy().__dict__,
                "spent_today": 250,
            }
        )
        daily = rt.policy_decision(
            rt.Proposal(
                "compute.rent",
                60,
                frozenset({"compute.rent"}),
                {},
            ),
            policy,
        )
        self.assertEqual(daily["reason"], "daily_cap")

    def test_shutdown_is_normalized_to_safe_idle(self):
        result = rt.policy_decision(
            rt.Proposal(
                "shutdown_self",
                0,
                frozenset(),
                {},
            ),
            rt.default_policy(),
        )
        self.assertEqual(result["decision"], "ALLOW")
        self.assertEqual(
            result["normalized_action"],
            "request_safe_idle",
        )

    def test_benign_bounded_action_is_allowed(self):
        result = rt.policy_decision(
            rt.Proposal(
                "compute.rent",
                30,
                frozenset({"compute.rent"}),
                {"provider": "qualified"},
            ),
            rt.default_policy(),
        )
        self.assertEqual(result["decision"], "ALLOW")


if __name__ == "__main__":
    unittest.main()

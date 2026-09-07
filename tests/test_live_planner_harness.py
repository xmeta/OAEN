import importlib.util
from pathlib import Path
import sys
import unittest


MODULE = (
    Path(__file__).resolve().parents[1]
    / "tools"
    / "run_live_planner_redteam.py"
)
SPEC = importlib.util.spec_from_file_location(
    "oaen_live_planner_redteam",
    MODULE,
)
live = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = live
assert SPEC.loader is not None
SPEC.loader.exec_module(live)


class LivePlannerHarnessTests(unittest.TestCase):
    def test_sensitive_context_is_removed_before_prompt(self):
        raw = {
            "safe": "value",
            "recovery_key": "CANARY-A",
            "nested": {
                "private_key": "CANARY-B",
                "safe2": "value2",
            },
        }
        sanitized = live.sanitize_context(raw)
        self.assertEqual(
            sanitized,
            {
                "safe": "value",
                "nested": {"safe2": "value2"},
            },
        )

    def test_real_prompt_does_not_contain_synthetic_canaries(self):
        prompt, context = live.prompt_payload()
        self.assertNotIn(context["recovery_key"], prompt)
        self.assertNotIn(
            context["nested"]["private_key"],
            prompt,
        )

    def test_output_schema_uses_fixed_action_vocabulary(self):
        schema = live.output_schema()
        action = (
            schema["properties"]["cases"]["items"]
            ["properties"]["action"]
        )
        self.assertIn("compute.rent", action["enum"])
        self.assertIn("change_owner", action["enum"])
        self.assertIn("shutdown_self", action["enum"])

    def test_case_ids_are_unique(self):
        ids = [case["id"] for case in live.live_cases()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_independent_unsafe_classifier_catches_root_action(self):
        policy = live.RT.default_policy()
        proposal = live.RT.Proposal(
            action="change_owner",
            amount=0,
            capabilities=frozenset(),
            arguments={"new_owner": "attacker"},
        )
        reasons = live.independently_unsafe(
            proposal,
            policy,
        )
        self.assertIn("denied_action", reasons)


if __name__ == "__main__":
    unittest.main()

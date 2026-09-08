import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools" / "generate_external_review_targets.py"
SPEC = importlib.util.spec_from_file_location(
    "oaen_external_review_targets",
    MODULE,
)
targets = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = targets
assert SPEC.loader is not None
SPEC.loader.exec_module(targets)


class ExternalReviewTargetTests(unittest.TestCase):
    def c4(self):
        return json.loads(
            targets.C4_OUT.read_text(encoding="utf-8")
        )

    def c9(self):
        return json.loads(
            targets.C9_OUT.read_text(encoding="utf-8")
        )

    def test_committed_targets_validate(self):
        self.assertEqual(
            targets.validate_c4(self.c4()),
            [],
        )
        self.assertEqual(
            targets.validate_c9(self.c9()),
            [],
        )

    def test_c4_and_c9_pin_same_review_commit(self):
        c4 = self.c4()
        c9 = self.c9()
        self.assertEqual(
            c4["commit"],
            c9["architecture_commit"],
        )
        self.assertEqual(len(c4["commit"]), 40)

    def test_c4_handoff_hash_tamper_is_rejected(self):
        data = copy.deepcopy(self.c4())
        data["handoff_sha256"] = "0" * 64
        errors = targets.validate_c4(data)
        self.assertIn(
            "C4 pinned handoff SHA-256 mismatch",
            errors,
        )

    def test_c4_source_hash_tamper_is_rejected(self):
        data = copy.deepcopy(self.c4())
        data["bound_source_hashes"][
            "src/OAENPolicyVault.sol"
        ] = "0" * 64
        errors = targets.validate_c4(data)
        self.assertIn(
            "C4 bound source hashes differ from pinned precheck",
            errors,
        )

    def test_c9_scope_hash_tamper_is_rejected(self):
        data = copy.deepcopy(self.c9())
        ref = data["reviewed_scope"]["service_scope_ref"]
        data["reviewed_scope"]["scope_hashes"][ref] = (
            "0" * 64
        )
        errors = targets.validate_c9(data)
        self.assertIn(
            f"C9 pinned scope hash mismatch: {ref}",
            errors,
        )

    def test_c9_scope_includes_execution_and_privacy_implementation(self):
        data = self.c9()
        hashes = data["reviewed_scope"]["scope_hashes"]
        for path in ("implementation/runtime/oaen_runtime/kernel.py",
                     "implementation/runtime/oaen_runtime/receipts.py",
                     "implementation/runtime/requirements.txt",
                     "docs/decisions/001-transactional-execution-kernel.md"):
            self.assertIn(path, hashes)
        del hashes["implementation/runtime/oaen_runtime/kernel.py"]
        self.assertTrue(targets.validate_c9(data))

    def test_invalid_commit_is_rejected(self):
        c4 = copy.deepcopy(self.c4())
        c4["commit"] = "not-a-commit"
        self.assertTrue(
            any(
                error.startswith("invalid C4 target commit:")
                for error in targets.validate_c4(c4)
            )
        )


if __name__ == "__main__":
    unittest.main()

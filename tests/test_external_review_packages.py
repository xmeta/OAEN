import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools" / "build_external_review_packages.py"
SPEC = importlib.util.spec_from_file_location(
    "oaen_external_review_packages",
    MODULE,
)
packages = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = packages
assert SPEC.loader is not None
SPEC.loader.exec_module(packages)


class ExternalReviewPackageTests(unittest.TestCase):
    def test_packages_build_and_validate(self):
        with tempfile.TemporaryDirectory() as td:
            result = packages.build(Path(td))
            self.assertTrue(result["ok"])
            self.assertEqual(result["errors"], [])

            for package in result["packages"].values():
                path = Path(package["path"])
                self.assertTrue(path.exists())
                self.assertEqual(
                    packages.validate_zip(path),
                    [],
                )

    def test_package_build_is_reproducible(self):
        with tempfile.TemporaryDirectory() as a:
            with tempfile.TemporaryDirectory() as b:
                first = packages.build(Path(a))
                second = packages.build(Path(b))

        self.assertEqual(
            first["packages"]["C4"]["sha256"],
            second["packages"]["C4"]["sha256"],
        )
        self.assertEqual(
            first["packages"]["C9"]["sha256"],
            second["packages"]["C9"]["sha256"],
        )

    def test_c4_package_contains_audit_material(self):
        with tempfile.TemporaryDirectory() as td:
            result = packages.build(Path(td))
            path = Path(result["packages"]["C4"]["path"])
            with zipfile.ZipFile(path) as archive:
                names = set(archive.namelist())

        required = {
            "OAEN-C4-AUDIT/REVIEW_TARGET.json",
            "OAEN-C4-AUDIT/MANIFEST.sha256",
            "OAEN-C4-AUDIT/contracts/evm/src/OAENPolicyVault.sol",
            "OAEN-C4-AUDIT/contracts/evm/AUDIT_HANDOFF.adoc",
            "OAEN-C4-AUDIT/evidence/core-pilot/c4-contract-precheck.json",
            "OAEN-C4-AUDIT/gates/core-pilot/C4-contract-audit.example.json",
        }
        self.assertTrue(required.issubset(names))

    def test_c9_package_contains_legal_scope_and_spec(self):
        with tempfile.TemporaryDirectory() as td:
            result = packages.build(Path(td))
            path = Path(result["packages"]["C9"]["path"])
            with zipfile.ZipFile(path) as archive:
                names = set(archive.namelist())

        required = {
            "OAEN-C9-LEGAL-REVIEW/REVIEW_TARGET.json",
            "OAEN-C9-LEGAL-REVIEW/MANIFEST.sha256",
            "OAEN-C9-LEGAL-REVIEW/OAEN.adoc",
            "OAEN-C9-LEGAL-REVIEW/legal/core-pilot/LEGAL_REVIEW_HANDOFF.adoc",
            "OAEN-C9-LEGAL-REVIEW/legal/core-pilot/C9_REVIEW_SCOPE.adoc",
            "OAEN-C9-LEGAL-REVIEW/gates/core-pilot/C9-legal-review.example.json",
        }
        self.assertTrue(required.issubset(names))


if __name__ == "__main__":
    unittest.main()

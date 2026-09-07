import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools" / "validate_core_gates.py"
SPEC = importlib.util.spec_from_file_location(
    "oaen_gate_validator",
    MODULE,
)
validator = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = validator
assert SPEC.loader is not None
SPEC.loader.exec_module(validator)


class GateValidatorTests(unittest.TestCase):
    def current_precheck(self):
        return json.loads(
            (
                ROOT
                / "evidence"
                / "core-pilot"
                / "c4-contract-precheck.json"
            ).read_text(encoding="utf-8")
        )

    def valid_c4_evidence(self):
        hashes = self.current_precheck()["target"]["source_hashes"]
        return {
            "schema": "oaen-c4-contract-audit/1",
            "status": "COMPLETE",
            "target": {
                "repository": "xmeta/OAEN",
                "commit": "a" * 40,
                "components": [
                    "contracts/evm/src/OAENPolicyVault.sol"
                ],
                "precheck_ref": (
                    "evidence/core-pilot/"
                    "c4-contract-precheck.json"
                ),
                "audit_scope_ref": (
                    "contracts/evm/AUDIT_SCOPE.adoc"
                ),
                "threat_model_ref": (
                    "contracts/evm/THREAT_MODEL.adoc"
                ),
                "severity_rubric_ref": (
                    "contracts/evm/SEVERITY_RUBRIC.adoc"
                ),
                "source_hashes": hashes,
            },
            "auditor": {
                "name_or_org": "Independent Reviewer",
                "independence_statement": (
                    "No implementation authorship or financial "
                    "interest in the audited deployment."
                ),
            },
            "report_ref": "https://example.invalid/audit.pdf",
            "findings": {
                "critical_open": 0,
                "high_open": 0,
                "medium_open": 0,
                "low_open": 0,
                "dispositions_ref": None,
                "remediation_refs": [],
            },
            "disposition": "APPROVED",
        }

    def validate_temp_c4(self, data):
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            encoding="utf-8",
            delete=False,
        ) as handle:
            json.dump(data, handle)
            path = Path(handle.name)
        try:
            return validator.validate_external_evidence(
                path,
                "C4",
            )
        finally:
            path.unlink(missing_ok=True)

    def test_current_gate_state_keeps_external_blockers(self):
        status = validator.load_json(validator.STATUS_FILE)
        errors, blockers = validator.validate_status(status)
        self.assertEqual(errors, [])
        self.assertEqual(blockers, ["C4", "C9"])

    def test_well_formed_external_c4_record_passes_schema_checks(self):
        self.assertEqual(
            self.validate_temp_c4(self.valid_c4_evidence()),
            [],
        )

    def test_c4_source_hash_tamper_is_rejected(self):
        evidence = self.valid_c4_evidence()
        evidence["target"]["source_hashes"] = copy.deepcopy(
            evidence["target"]["source_hashes"]
        )
        evidence["target"]["source_hashes"][
            "src/OAENPolicyVault.sol"
        ] = "0" * 64

        errors = self.validate_temp_c4(evidence)
        self.assertIn(
            "C4 audited source hashes differ from precheck",
            errors,
        )

    def test_c4_high_finding_blocks_completion(self):
        evidence = self.valid_c4_evidence()
        evidence["findings"]["high_open"] = 1

        errors = self.validate_temp_c4(evidence)
        self.assertIn(
            "C4 high_open must equal 0",
            errors,
        )

    def test_c4_open_medium_requires_disposition(self):
        evidence = self.valid_c4_evidence()
        evidence["findings"]["medium_open"] = 1

        errors = self.validate_temp_c4(evidence)
        self.assertIn(
            "C4 open Medium/Low findings require dispositions_ref",
            errors,
        )

    def test_c4_non_approval_disposition_is_rejected(self):
        evidence = self.valid_c4_evidence()
        evidence["disposition"] = "NOT_REVIEWED"

        errors = self.validate_temp_c4(evidence)
        self.assertIn(
            "C4 disposition is not an approval",
            errors,
        )


if __name__ == "__main__":
    unittest.main()

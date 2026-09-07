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

    def valid_c9_evidence(self):
        scope_ref = "legal/core-pilot/C9_REVIEW_SCOPE.adoc"
        checklist_ref = (
            "legal/core-pilot/JURISDICTION_CHECKLIST.adoc"
        )
        scope_hashes = {
            scope_ref: validator.sha256_file(ROOT / scope_ref),
            checklist_ref: validator.sha256_file(
                ROOT / checklist_ref
            ),
        }
        domains = {
            name: {
                "status": "CLEARED",
                "rationale": (
                    "Synthetic validator fixture; not a legal opinion."
                ),
                "authority_refs": [
                    "https://example.invalid/primary-authority"
                ],
            }
            for name in validator.C9_REQUIRED_DOMAINS
        }
        return {
            "schema": "oaen-c9-legal-review/1",
            "status": "COMPLETE",
            "jurisdiction": {
                "country_or_territory": "Example Jurisdiction",
                "subdivision": None,
            },
            "deployment_entity": {
                "legal_name": "Example Entity",
                "entity_type": "Example Type",
                "place_of_establishment": "Example Jurisdiction",
            },
            "reviewed_scope": {
                "architecture_commit": "b" * 40,
                "service_scope_ref": "OAEN.adoc",
                "data_flow_ref": (
                    "chapters/02_assurance_routing_receipts.adoc"
                ),
                "payment_flow_ref": (
                    "chapters/03_survival_and_continuity.adoc"
                ),
                "authority_model_ref": (
                    "chapters/04_compute_state_security.adoc"
                ),
                "c9_scope_ref": scope_ref,
                "jurisdiction_checklist_ref": checklist_ref,
                "scope_hashes": scope_hashes,
            },
            "reviewer": {
                "name_or_org": "Qualified Reviewer",
                "qualification_basis": (
                    "Synthetic qualification fixture."
                ),
                "independence_statement": (
                    "Synthetic independence fixture."
                ),
                "review_date": "2026-09-08",
            },
            "review_ref": (
                "https://example.invalid/legal-review.pdf"
            ),
            "regulated_activity_triggers": [
                {
                    "id": "payment_services",
                    "determination": "NOT_TRIGGERED",
                    "rationale": (
                        "Synthetic resolved trigger fixture."
                    ),
                    "authority_refs": [
                        "https://example.invalid/authority"
                    ],
                    "required_controls": [],
                },
                {
                    "id": "consumer_service",
                    "determination": "TRIGGERED",
                    "rationale": (
                        "Synthetic triggered fixture."
                    ),
                    "authority_refs": [
                        "https://example.invalid/authority"
                    ],
                    "required_controls": [
                        "Synthetic disclosure control"
                    ],
                },
            ],
            "review_domains": domains,
            "conditions": [],
            "deployment_disposition": "APPROVED",
            "change_invalidation_acknowledged": True,
        }

    def validate_temp_c9(self, data):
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
                "C9",
            )
        finally:
            path.unlink(missing_ok=True)

    def test_well_formed_external_c9_record_passes_schema_checks(self):
        self.assertEqual(
            self.validate_temp_c9(self.valid_c9_evidence()),
            [],
        )

    def test_c9_unresolved_trigger_blocks_completion(self):
        evidence = self.valid_c9_evidence()
        evidence["regulated_activity_triggers"][0][
            "determination"
        ] = "UNREVIEWED"

        errors = self.validate_temp_c9(evidence)
        self.assertTrue(
            any(
                error.startswith("C9 unresolved trigger")
                for error in errors
            )
        )

    def test_c9_missing_review_domain_blocks_completion(self):
        evidence = self.valid_c9_evidence()
        del evidence["review_domains"]["data_privacy"]

        errors = self.validate_temp_c9(evidence)
        self.assertTrue(
            any(
                error.startswith("C9 missing review domains:")
                for error in errors
            )
        )

    def test_c9_scope_hash_tamper_is_rejected(self):
        evidence = self.valid_c9_evidence()
        ref = evidence["reviewed_scope"]["c9_scope_ref"]
        evidence["reviewed_scope"]["scope_hashes"][ref] = (
            "0" * 64
        )

        errors = self.validate_temp_c9(evidence)
        self.assertIn(
            f"C9 bound legal-review file changed: {ref}",
            errors,
        )

    def test_c9_conditional_approval_requires_conditions(self):
        evidence = self.valid_c9_evidence()
        evidence["deployment_disposition"] = (
            "APPROVED_WITH_CONDITIONS"
        )

        errors = self.validate_temp_c9(evidence)
        self.assertIn(
            "C9 conditional approval requires conditions",
            errors,
        )

    def test_c9_unresolved_condition_blocks_completion(self):
        evidence = self.valid_c9_evidence()
        evidence["deployment_disposition"] = (
            "APPROVED_WITH_CONDITIONS"
        )
        evidence["conditions"] = [
            {
                "id": "condition-1",
                "status": "OPEN",
                "rationale": "Synthetic unresolved condition.",
                "control_ref": "control://example",
            }
        ]

        errors = self.validate_temp_c9(evidence)
        self.assertTrue(
            any(
                error.startswith("C9 unresolved condition")
                for error in errors
            )
        )


if __name__ == "__main__":
    unittest.main()

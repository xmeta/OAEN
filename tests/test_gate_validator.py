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
                "qualification_basis": (
                    "Independent smart-contract security review "
                    "experience for EVM contracts."
                ),
            },
            "report_ref": "https://example.invalid/audit.pdf",
            "report_sha256": "1" * 64,
            "findings": {
                "critical_open": 0,
                "high_open": 0,
                "medium_open": 0,
                "low_open": 0,
                "informational_open": 0,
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

    def test_c4_non_hex_commit_is_rejected(self):
        evidence = self.valid_c4_evidence()
        evidence["target"]["commit"] = "not-a-commit"

        errors = self.validate_temp_c4(evidence)
        self.assertIn(
            "C4 target.commit must be a 40-hex Git commit",
            errors,
        )

    def test_c4_report_sha256_is_required(self):
        evidence = self.valid_c4_evidence()
        evidence["report_sha256"] = None

        errors = self.validate_temp_c4(evidence)
        self.assertTrue(
            any(
                "report_sha256" in error
                for error in errors
            )
        )

    def valid_c9_evidence(self):
        service_ref = "OAEN.adoc"
        data_ref = "chapters/02_assurance_routing_receipts.adoc"
        payment_ref = "chapters/03_survival_and_continuity.adoc"
        authority_ref = "chapters/04_compute_state_security.adoc"
        scope_ref = "legal/core-pilot/C9_REVIEW_SCOPE.adoc"
        checklist_ref = (
            "legal/core-pilot/JURISDICTION_CHECKLIST.adoc"
        )
        scope_hashes = {
            ref: validator.sha256_file(ROOT / ref)
            for ref in (
                service_ref,
                data_ref,
                payment_ref,
                authority_ref,
                scope_ref,
                checklist_ref,
            )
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
                "service_scope_ref": service_ref,
                "data_flow_ref": data_ref,
                "payment_flow_ref": payment_ref,
                "authority_model_ref": authority_ref,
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
            "review_sha256": "2" * 64,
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
        ref = evidence["reviewed_scope"]["service_scope_ref"]
        evidence["reviewed_scope"]["scope_hashes"][ref] = (
            "0" * 64
        )

        errors = self.validate_temp_c9(evidence)
        self.assertIn(
            f"C9 bound legal-review file changed: {ref}",
            errors,
        )

    def test_c9_non_hex_architecture_commit_is_rejected(self):
        evidence = self.valid_c9_evidence()
        evidence["reviewed_scope"]["architecture_commit"] = (
            "not-a-commit"
        )

        errors = self.validate_temp_c9(evidence)
        self.assertIn(
            "C9 architecture_commit must be a 40-hex Git commit",
            errors,
        )

    def test_c9_review_sha256_is_required(self):
        evidence = self.valid_c9_evidence()
        evidence["review_sha256"] = None

        errors = self.validate_temp_c9(evidence)
        self.assertTrue(
            any(
                "review_sha256" in error
                for error in errors
            )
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

    def c10_complete_fixture(self):
        return {
            "schema": "oaen-c10-production-pilot/1",
            "status": "COMPLETE",
            "pilot_id": "synthetic-pilot",
            "environment": {
                "jurisdiction_country_or_territory": (
                    "Example Jurisdiction"
                ),
                "jurisdiction_subdivision": None,
                "deployment_entity": "Example Entity",
                "architecture_commit": "c" * 40,
                "runtime_environment": "synthetic",
                "contract_deployment_ref": "synthetic://contract",
            },
            "precondition_gate_snapshot_ref": (
                "evidence/core-pilot/c10-preflight.json"
            ),
            "pilot_window": {
                "started_at": "2026-09-08T00:00:00Z",
                "ended_at": "2026-09-08T01:00:00Z",
            },
            "caps": {
                "value_unit": "TEST",
                "total_value": 100,
                "per_action": 10,
                "per_day": 50,
                "max_customers": 2,
                "max_paid_tasks": 5,
            },
            "controls": {
                "safe_halt": {
                    "tested": True,
                    "trace_ref": (
                        "pilot/core-pilot/"
                        "CONTROL_DRILL_TRACE.example.json"
                    ),
                },
                "rollback": {
                    "tested": True,
                    "trace_ref": (
                        "pilot/core-pilot/"
                        "CONTROL_DRILL_TRACE.example.json"
                    ),
                },
            },
            "results": {
                "paid_tasks_started": 1,
                "paid_tasks_completed": 1,
                "settlements_finalized": 1,
                "refunds_or_reversals": 0,
                "cap_bypass_events": 0,
                "unauthorized_actions": 0,
                "incidents_total": 0,
            },
            "paid_task_settlement_trace_ref": (
                "pilot/core-pilot/"
                "PAID_SETTLEMENT_TRACE.example.json"
            ),
            "incident_log_ref": (
                "pilot/core-pilot/"
                "INCIDENT_LOG.example.json"
            ),
            "disposition": "PASS",
        }

    def validate_temp_c10(self, data):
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
                "C10",
            )
        finally:
            path.unlink(missing_ok=True)

    def test_c10_complete_record_rejects_blocked_preflight(self):
        errors = self.validate_temp_c10(
            self.c10_complete_fixture()
        )
        self.assertIn(
            "C10 preflight is not READY",
            errors,
        )
        self.assertIn(
            "C10 preflight launch_allowed is not true",
            errors,
        )

    def test_c10_cap_bypass_blocks_completion(self):
        evidence = self.c10_complete_fixture()
        evidence["results"]["cap_bypass_events"] = 1

        errors = self.validate_temp_c10(evidence)
        self.assertIn(
            "C10 cap_bypass_events must equal 0",
            errors,
        )


if __name__ == "__main__":
    unittest.main()

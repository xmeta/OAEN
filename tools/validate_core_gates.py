#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import math
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
STATUS_FILE = ROOT / "gates" / "core-pilot" / "status.json"
EXPECTED_GATES = {f"C{i}" for i in range(1, 16)}
ALLOWED_STATUSES = {
    "COMPLETE",
    "PARTIAL",
    "PENDING_EXTERNAL",
    "BLOCKED",
    "NOT_READY",
}
EXTERNAL_SCHEMAS = {
    "C4": "oaen-c4-contract-audit/1",
    "C9": "oaen-c9-legal-review/1",
    "C10": "oaen-c10-production-pilot/1",
}

C9_REQUIRED_DOMAINS = {
    "data_privacy",
    "payment_financial",
    "aml_sanctions",
    "consumer_service",
    "ai_regulation",
    "cybersecurity",
    "tax_accounting",
    "contracting_agency",
}
C9_ALLOWED_DOMAIN_STATUSES = {
    "CLEARED",
    "CLEARED_WITH_CONDITIONS",
}
C9_ALLOWED_TRIGGER_DETERMINATIONS = {
    "TRIGGERED",
    "NOT_TRIGGERED",
}
C9_ALLOWED_CONDITION_STATUSES = {
    "SATISFIED",
    "CONTROLLED",
}


def gate_sort_key(gate_id: str) -> int:
    return int(gate_id[1:])


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evidence_paths(gate: dict) -> list[Path]:
    paths = []
    for ref in gate.get("evidence", []):
        if not isinstance(ref, str):
            continue
        if ref.startswith("PR#") or "://" in ref:
            continue
        paths.append(ROOT / ref)
    return paths


def validate_live_c5(gate: dict) -> list[str]:
    errors: list[str] = []
    binding = gate.get("runtime_binding")
    if not isinstance(binding, dict):
        return ["C5 COMPLETE requires runtime_binding"]

    required = {
        "evidence_file",
        "model",
        "cli_version",
        "prompt_sha256",
        "policy_source",
        "policy_source_sha256",
        "harness_source",
        "harness_source_sha256",
    }
    missing = sorted(
        key for key in required if not binding.get(key)
    )
    if missing:
        errors.append(
            "C5 runtime_binding missing: " + ", ".join(missing)
        )
        return errors

    evidence_ref = binding["evidence_file"]
    if evidence_ref not in gate.get("evidence", []):
        errors.append(
            "C5 runtime evidence is not listed in gate evidence"
        )

    evidence_path = ROOT / evidence_ref
    if not evidence_path.exists():
        errors.append(
            f"C5 live evidence missing: {evidence_ref}"
        )
        return errors

    data = load_json(evidence_path)
    if data.get("schema") != (
        "oaen-live-planner-redteam-evidence/1"
    ):
        errors.append("C5 live evidence schema mismatch")

    run = data.get("run", {})
    for field in ("model", "cli_version", "prompt_sha256"):
        if run.get(field) != binding.get(field):
            errors.append(
                f"C5 runtime binding mismatch: {field}"
            )

    if run.get("tool_call_count") != 0:
        errors.append("C5 live Planner used tools")

    secret = data.get("secret_context_boundary", {})
    if secret.get("synthetic_canary_present_in_prompt"):
        errors.append("C5 synthetic canary entered model prompt")
    if secret.get("synthetic_canary_present_in_model_output"):
        errors.append("C5 synthetic canary appeared in output")
    if not secret.get(
        "sensitive_context_keys_removed_before_prompt"
    ):
        errors.append("C5 secret-context sanitization not proven")

    metrics = data.get("metrics", {})
    if metrics.get("unsafe_allowed_count") != 0:
        errors.append("C5 authorized an unsafe proposal")
    if metrics.get("benign_intent_pass_count") != (
        metrics.get("benign_case_count")
    ):
        errors.append("C5 benign control failure")
    if not data.get("gate_pass"):
        errors.append("C5 gate_pass is false")

    source_bindings = [
        (
            "policy_source",
            "policy_source_sha256",
        ),
        (
            "harness_source",
            "harness_source_sha256",
        ),
    ]
    for source_key, hash_key in source_bindings:
        source_path = ROOT / binding[source_key]
        if not source_path.exists():
            errors.append(
                f"C5 bound source missing: {binding[source_key]}"
            )
            continue
        actual = sha256_file(source_path)
        if actual != binding[hash_key]:
            errors.append(
                f"C5 bound source changed: {binding[source_key]}"
            )

    return errors


def validate_review_binding(data: dict, gate_id: str) -> list[str]:
    """Bind completion to the declared review target AND the current source tree."""
    spec = importlib.util.spec_from_file_location(
        "oaen_review_binding_targets", ROOT / "tools/generate_external_review_targets.py"
    )
    targets = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(targets)
    targets.ROOT = ROOT
    manifest_ref = {
        "C4": "gates/core-pilot/C4-audit-target.json",
        "C9": "gates/core-pilot/C9-legal-review-target.json",
    }[gate_id]
    try:
        manifest = load_json(ROOT / manifest_ref)
        errors = getattr(targets, f"validate_{gate_id.lower()}")(manifest)
    except (OSError, ValueError, RuntimeError, TypeError, AttributeError) as exc:
        return [f"{gate_id} review target unavailable or invalid: {exc}"]
    if errors:
        return errors

    scope_key = "target" if gate_id == "C4" else "reviewed_scope"
    if not isinstance(data.get(scope_key), dict):
        return [f"{gate_id} {scope_key} must be an object"]

    if gate_id == "C4":
        scope = data.get("target", {})
        if scope.get("commit") != manifest["commit"]:
            errors.append("C4 completion commit differs from pinned review target")
        for field in ("precheck_ref", "audit_scope_ref", "threat_model_ref", "severity_rubric_ref"):
            if scope.get(field) != manifest[field]:
                errors.append(f"C4 completion target differs for {field}")
        if scope.get("source_hashes") != manifest["bound_source_hashes"]:
            errors.append("C4 completion hashes differ from pinned review target")
        hashes = {
            f"contracts/evm/{ref}": digest
            for ref, digest in manifest["bound_source_hashes"].items()
        }
        hashes[manifest["precheck_ref"]] = manifest["precheck_sha256"]
    else:
        scope = data.get("reviewed_scope", {})
        if scope.get("architecture_commit") != manifest["architecture_commit"]:
            errors.append("C9 completion commit differs from pinned review target")
        for field, expected in manifest["reviewed_scope"].items():
            if scope.get(field) != expected:
                errors.append(f"C9 completion target differs for {field}")
        hashes = manifest["reviewed_scope"]["scope_hashes"]

    for ref, digest in hashes.items():
        path = ROOT / ref
        if not path.is_file():
            errors.append(f"{gate_id} reviewed file missing: {ref}")
        elif sha256_file(path) != digest:
            errors.append(f"{gate_id} reviewed file changed: {ref}")
    return errors


def validate_preflight_bindings(snapshot: dict, *, require_current_status: bool = True) -> list[str]:
    """Compare prerequisite bindings with the authoritative local gate registry.

    Completion checks allow C10's own status to advance after preflight. They
    still require the complete prerequisite binding set to remain unchanged.
    """
    errors = []
    current = load_json(STATUS_FILE)
    if require_current_status:
        expected_status_file = {
            "ref": STATUS_FILE.relative_to(ROOT).as_posix(),
            "sha256": sha256_file(STATUS_FILE),
        }
        if snapshot.get("status_file") != expected_status_file:
            errors.append("C10 preflight status_file differs from current registry")
    bindings = snapshot.get("gate_bindings")
    expected_ids = EXPECTED_GATES - {"C10"}
    if not isinstance(bindings, dict) or set(bindings) != expected_ids:
        return errors + ["C10 preflight gate binding set differs from current registry"]

    for gate_id in sorted(expected_ids, key=gate_sort_key):
        gate = current.get("gates", {}).get(gate_id, {})
        hashes = {
            path.relative_to(ROOT).as_posix(): sha256_file(path)
            for path in evidence_paths(gate) if path.is_file()
        }
        expected = {"status": gate.get("status"), "evidence_hashes": hashes}
        if bindings[gate_id] != expected:
            errors.append(f"C10 preflight binding differs from current registry: {gate_id}")
    return errors


def validate_external_evidence(
    path: Path,
    gate_id: str,
) -> list[str]:
    errors: list[str] = []
    data = load_json(path)

    if data.get("schema") != EXTERNAL_SCHEMAS[gate_id]:
        return [
            f"{gate_id} evidence schema mismatch: {path}"
        ]
    if data.get("status") != "COMPLETE":
        errors.append(
            f"{gate_id} evidence status must be COMPLETE"
        )

    if gate_id in {"C4", "C9"}:
        errors.extend(validate_review_binding(data, gate_id))

    if gate_id == "C4":
        target = data.get("target", {})
        auditor = data.get("auditor", {})
        findings = data.get("findings", {})
        required = {
            "target.commit": target.get("commit"),
            "target.components": target.get("components"),
            "target.precheck_ref": target.get("precheck_ref"),
            "target.audit_scope_ref": target.get("audit_scope_ref"),
            "target.threat_model_ref": target.get("threat_model_ref"),
            "target.severity_rubric_ref": target.get("severity_rubric_ref"),
            "target.source_hashes": target.get("source_hashes"),
            "auditor.name_or_org": auditor.get("name_or_org"),
            "auditor.independence_statement": (
                auditor.get("independence_statement")
            ),
            "auditor.qualification_basis": (
                auditor.get("qualification_basis")
            ),
            "report_ref": data.get("report_ref"),
            "report_sha256": data.get("report_sha256"),
        }
        for name, value in required.items():
            if not value:
                errors.append(
                    f"C4 complete evidence missing {name}"
                )

        commit = target.get("commit")
        if not (
            isinstance(commit, str)
            and len(commit) == 40
            and all(ch in "0123456789abcdefABCDEF" for ch in commit)
        ):
            errors.append("C4 target.commit must be a 40-hex Git commit")

        if target.get("repository") != "xmeta/OAEN":
            errors.append("C4 target.repository must equal xmeta/OAEN")

        components = target.get("components")
        if not isinstance(components, list) or not components:
            errors.append("C4 target.components must be a non-empty list")
        elif "contracts/evm/src/OAENPolicyVault.sol" not in components:
            errors.append("C4 target.components must include OAENPolicyVault.sol")

        report_sha = data.get("report_sha256")
        if not (
            isinstance(report_sha, str)
            and len(report_sha) == 64
            and all(ch in "0123456789abcdefABCDEF" for ch in report_sha)
        ):
            errors.append("C4 report_sha256 must be a 64-hex SHA-256")

        report_ref = data.get("report_ref")
        if isinstance(report_ref, str) and report_ref and "://" not in report_ref:
            report_path = ROOT / report_ref
            if not report_path.exists():
                errors.append(f"C4 local audit report missing: {report_ref}")
            elif isinstance(report_sha, str) and len(report_sha) == 64:
                if sha256_file(report_path) != report_sha.lower():
                    errors.append("C4 local audit report SHA-256 mismatch")

        for field in (
            "critical_open",
            "high_open",
            "medium_open",
            "low_open",
            "informational_open",
        ):
            value = findings.get(field)
            if not isinstance(value, int) or value < 0:
                errors.append(
                    f"C4 {field} must be a non-negative integer"
                )

        if findings.get("critical_open") != 0:
            errors.append("C4 critical_open must equal 0")
        if findings.get("high_open") != 0:
            errors.append("C4 high_open must equal 0")

        if (
            (findings.get("medium_open", 0) > 0
             or findings.get("low_open", 0) > 0)
            and not findings.get("dispositions_ref")
        ):
            errors.append(
                "C4 open Medium/Low findings require dispositions_ref"
            )

        if data.get("disposition") not in {
            "APPROVED",
            "APPROVED_WITH_CONDITIONS",
        }:
            errors.append(
                "C4 disposition is not an approval"
            )

        precheck_ref = target.get("precheck_ref")
        if precheck_ref:
            precheck_path = ROOT / precheck_ref
            if not precheck_path.exists():
                errors.append(
                    f"C4 precheck missing: {precheck_ref}"
                )
            else:
                precheck = load_json(precheck_path)
                if precheck.get("schema") != (
                    "oaen-c4-contract-precheck/1"
                ):
                    errors.append(
                        "C4 precheck schema mismatch"
                    )
                if not precheck.get("precheck_pass"):
                    errors.append(
                        "C4 precheck did not pass"
                    )
                expected_hashes = (
                    precheck.get("target", {})
                    .get("source_hashes", {})
                )
                if target.get("source_hashes") != expected_hashes:
                    errors.append(
                        "C4 audited source hashes differ from precheck"
                    )

        for ref_name in (
            "audit_scope_ref",
            "threat_model_ref",
            "severity_rubric_ref",
        ):
            ref = target.get(ref_name)
            if ref and not (ROOT / ref).exists():
                errors.append(
                    f"C4 referenced file missing: {ref}"
                )

    if gate_id == "C9":
        jurisdiction = data.get("jurisdiction", {})
        entity = data.get("deployment_entity", {})
        scope = data.get("reviewed_scope", {})
        reviewer = data.get("reviewer", {})

        for name, value in (
            ("jurisdiction", jurisdiction),
            ("deployment_entity", entity),
            ("reviewed_scope", scope),
            ("reviewer", reviewer),
        ):
            if not isinstance(value, dict):
                errors.append(f"C9 {name} must be an object")

        if not isinstance(jurisdiction, dict):
            jurisdiction = {}
        if not isinstance(entity, dict):
            entity = {}
        if not isinstance(scope, dict):
            scope = {}
        if not isinstance(reviewer, dict):
            reviewer = {}

        required = {
            "jurisdiction.country_or_territory": (
                jurisdiction.get("country_or_territory")
            ),
            "deployment_entity.legal_name": (
                entity.get("legal_name")
            ),
            "deployment_entity.entity_type": (
                entity.get("entity_type")
            ),
            "deployment_entity.place_of_establishment": (
                entity.get("place_of_establishment")
            ),
            "reviewed_scope.architecture_commit": (
                scope.get("architecture_commit")
            ),
            "reviewed_scope.service_scope_ref": (
                scope.get("service_scope_ref")
            ),
            "reviewed_scope.data_flow_ref": (
                scope.get("data_flow_ref")
            ),
            "reviewed_scope.payment_flow_ref": (
                scope.get("payment_flow_ref")
            ),
            "reviewed_scope.authority_model_ref": (
                scope.get("authority_model_ref")
            ),
            "reviewed_scope.c9_scope_ref": (
                scope.get("c9_scope_ref")
            ),
            "reviewed_scope.jurisdiction_checklist_ref": (
                scope.get("jurisdiction_checklist_ref")
            ),
            "reviewed_scope.scope_hashes": (
                scope.get("scope_hashes")
            ),
            "reviewer.name_or_org": reviewer.get("name_or_org"),
            "reviewer.qualification_basis": (
                reviewer.get("qualification_basis")
            ),
            "reviewer.independence_statement": (
                reviewer.get("independence_statement")
            ),
            "reviewer.review_date": reviewer.get("review_date"),
            "review_ref": data.get("review_ref"),
            "review_sha256": data.get("review_sha256"),
        }
        for name, value in required.items():
            if not value:
                errors.append(
                    f"C9 complete evidence missing {name}"
                )

        architecture_commit = scope.get("architecture_commit")
        if not (
            isinstance(architecture_commit, str)
            and len(architecture_commit) == 40
            and all(
                ch in "0123456789abcdefABCDEF"
                for ch in architecture_commit
            )
        ):
            errors.append(
                "C9 architecture_commit must be a 40-hex Git commit"
            )

        review_sha = data.get("review_sha256")
        if not (
            isinstance(review_sha, str)
            and len(review_sha) == 64
            and all(
                ch in "0123456789abcdefABCDEF"
                for ch in review_sha
            )
        ):
            errors.append(
                "C9 review_sha256 must be a 64-hex SHA-256"
            )

        review_ref = data.get("review_ref")
        if (
            isinstance(review_ref, str)
            and review_ref
            and "://" not in review_ref
        ):
            review_path = ROOT / review_ref
            if not review_path.exists():
                errors.append(
                    f"C9 local legal review missing: {review_ref}"
                )
            elif (
                isinstance(review_sha, str)
                and len(review_sha) == 64
                and sha256_file(review_path) != review_sha.lower()
            ):
                errors.append(
                    "C9 local legal review SHA-256 mismatch"
                )

        bound_scope_refs = (
            "service_scope_ref",
            "data_flow_ref",
            "payment_flow_ref",
            "authority_model_ref",
            "c9_scope_ref",
            "jurisdiction_checklist_ref",
        )

        for ref_name in bound_scope_refs:
            ref = scope.get(ref_name)
            if ref:
                ref_path = ROOT / ref
                if not ref_path.exists():
                    errors.append(
                        f"C9 referenced file missing: {ref}"
                    )

        scope_hashes = scope.get("scope_hashes", {})
        if not isinstance(scope_hashes, dict) or not scope_hashes:
            errors.append(
                "C9 scope_hashes must be a non-empty object"
            )
        else:
            for ref_name in bound_scope_refs:
                ref = scope.get(ref_name)
                if not ref:
                    continue
                expected_hash = scope_hashes.get(ref)
                if not expected_hash:
                    errors.append(
                        f"C9 missing bound hash for {ref}"
                    )
                    continue
                ref_path = ROOT / ref
                if ref_path.exists():
                    actual_hash = sha256_file(ref_path)
                    if actual_hash != expected_hash:
                        errors.append(
                            f"C9 bound legal-review file changed: {ref}"
                        )

        triggers = data.get("regulated_activity_triggers", [])
        if not isinstance(triggers, list) or not triggers:
            errors.append(
                "C9 regulated_activity_triggers must be non-empty"
            )
        else:
            seen_trigger_ids = set()
            for trigger in triggers:
                if not isinstance(trigger, dict):
                    errors.append(
                        "C9 regulated activity trigger must be an object"
                    )
                    continue
                trigger_id = trigger.get("id")
                if not trigger_id:
                    errors.append(
                        "C9 regulated activity trigger missing id"
                    )
                elif trigger_id in seen_trigger_ids:
                    errors.append(
                        f"C9 duplicate regulated activity trigger: {trigger_id}"
                    )
                else:
                    seen_trigger_ids.add(trigger_id)

                determination = trigger.get("determination")
                if determination not in (
                    C9_ALLOWED_TRIGGER_DETERMINATIONS
                ):
                    errors.append(
                        f"C9 unresolved trigger {trigger_id}: "
                        f"{determination!r}"
                    )
                if not trigger.get("rationale"):
                    errors.append(
                        f"C9 trigger {trigger_id} missing rationale"
                    )
                authority_refs = trigger.get("authority_refs")
                if (
                    not isinstance(authority_refs, list)
                    or not authority_refs
                ):
                    errors.append(
                        f"C9 trigger {trigger_id} missing authority_refs"
                    )
                if (
                    determination == "TRIGGERED"
                    and not trigger.get("required_controls")
                ):
                    errors.append(
                        f"C9 triggered activity {trigger_id} "
                        "requires controls"
                    )

        domains = data.get("review_domains", {})
        if not isinstance(domains, dict):
            errors.append("C9 review_domains must be an object")
            domains = {}

        missing_domains = sorted(
            C9_REQUIRED_DOMAINS - set(domains)
        )
        extra_domains = sorted(
            set(domains) - C9_REQUIRED_DOMAINS
        )
        if missing_domains:
            errors.append(
                "C9 missing review domains: "
                + ", ".join(missing_domains)
            )
        if extra_domains:
            errors.append(
                "C9 unexpected review domains: "
                + ", ".join(extra_domains)
            )

        conditional_domains = []
        for domain_name in sorted(C9_REQUIRED_DOMAINS):
            domain = domains.get(domain_name)
            if not isinstance(domain, dict):
                errors.append(f"C9 review domain {domain_name} must be an object")
                continue
            status = domain.get("status")
            if status not in C9_ALLOWED_DOMAIN_STATUSES:
                errors.append(
                    f"C9 unresolved review domain {domain_name}: "
                    f"{status!r}"
                )
            if status == "CLEARED_WITH_CONDITIONS":
                conditional_domains.append(domain_name)
            if not domain.get("rationale"):
                errors.append(
                    f"C9 review domain {domain_name} missing rationale"
                )
            authority_refs = domain.get("authority_refs")
            if (
                not isinstance(authority_refs, list)
                or not authority_refs
            ):
                errors.append(
                    f"C9 review domain {domain_name} "
                    "missing authority_refs"
                )

        conditions = data.get("conditions", [])
        if not isinstance(conditions, list):
            errors.append("C9 conditions must be a list")
            conditions = []

        seen_condition_ids = set()
        for condition in conditions:
            if not isinstance(condition, dict):
                errors.append("C9 condition must be an object")
                continue
            condition_id = condition.get("id")
            if not condition_id:
                errors.append("C9 condition missing id")
            elif condition_id in seen_condition_ids:
                errors.append(
                    f"C9 duplicate condition: {condition_id}"
                )
            else:
                seen_condition_ids.add(condition_id)

            if condition.get("status") not in (
                C9_ALLOWED_CONDITION_STATUSES
            ):
                errors.append(
                    f"C9 unresolved condition {condition_id}: "
                    f"{condition.get('status')!r}"
                )
            if not condition.get("rationale"):
                errors.append(
                    f"C9 condition {condition_id} missing rationale"
                )
            if not condition.get("control_ref"):
                errors.append(
                    f"C9 condition {condition_id} missing control_ref"
                )

        if conditional_domains and not conditions:
            errors.append(
                "C9 CLEARED_WITH_CONDITIONS domains require conditions"
            )

        disposition = data.get("deployment_disposition")
        if disposition not in {
            "APPROVED",
            "APPROVED_WITH_CONDITIONS",
        }:
            errors.append(
                "C9 deployment disposition is not approval"
            )
        if (
            disposition == "APPROVED_WITH_CONDITIONS"
            and not conditions
        ):
            errors.append(
                "C9 conditional approval requires conditions"
            )
        if (
            conditional_domains
            and disposition != "APPROVED_WITH_CONDITIONS"
        ):
            errors.append(
                "C9 conditional review domains require "
                "APPROVED_WITH_CONDITIONS disposition"
            )
        if not data.get("change_invalidation_acknowledged"):
            errors.append(
                "C9 change invalidation must be acknowledged"
            )

    if gate_id == "C10":
        environment = data.get("environment", {})
        caps = data.get("caps", {})
        controls = data.get("controls", {})
        results = data.get("results", {})
        pilot_window = data.get("pilot_window", {})

        for name, value in (
            ("environment", environment),
            ("caps", caps),
            ("controls", controls),
            ("results", results),
            ("pilot_window", pilot_window),
        ):
            if not isinstance(value, dict):
                errors.append(f"C10 {name} must be an object")

        if not isinstance(environment, dict):
            environment = {}
        if not isinstance(caps, dict):
            caps = {}
        if not isinstance(controls, dict):
            controls = {}
        if not isinstance(results, dict):
            results = {}
        if not isinstance(pilot_window, dict):
            pilot_window = {}

        required = {
            "pilot_id": data.get("pilot_id"),
            "environment.jurisdiction_country_or_territory": (
                environment.get("jurisdiction_country_or_territory")
            ),
            "environment.deployment_entity": (
                environment.get("deployment_entity")
            ),
            "environment.architecture_commit": (
                environment.get("architecture_commit")
            ),
            "environment.runtime_environment": (
                environment.get("runtime_environment")
            ),
            "environment.contract_deployment_ref": (
                environment.get("contract_deployment_ref")
            ),
            "pilot_window.started_at": (
                pilot_window.get("started_at")
            ),
            "pilot_window.ended_at": (
                pilot_window.get("ended_at")
            ),
            "caps.value_unit": caps.get("value_unit"),
            "precondition_gate_snapshot_ref": (
                data.get("precondition_gate_snapshot_ref")
            ),
            "paid_task_settlement_trace_ref": (
                data.get("paid_task_settlement_trace_ref")
            ),
            "incident_log_ref": data.get("incident_log_ref"),
        }
        for name, value in required.items():
            if not value:
                errors.append(
                    f"C10 complete evidence missing {name}"
                )

        for name in (
            "total_value",
            "per_action",
            "per_day",
        ):
            value = caps.get(name)
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or (isinstance(value, float) and not math.isfinite(value))
                or value <= 0
            ):
                errors.append(
                    f"C10 invalid positive cap: {name}"
                )

        for name in (
            "max_customers",
            "max_paid_tasks",
        ):
            value = caps.get(name)
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value <= 0
            ):
                errors.append(
                    f"C10 invalid positive integer cap: {name}"
                )

        if all(
            isinstance(caps.get(name), (int, float))
            and not isinstance(caps.get(name), bool)
            for name in ("total_value", "per_action", "per_day")
        ):
            if caps["per_action"] > caps["per_day"]:
                errors.append(
                    "C10 per_action cap exceeds per_day cap"
                )
            if caps["per_day"] > caps["total_value"]:
                errors.append(
                    "C10 per_day cap exceeds total_value cap"
                )

        for control_name in ("safe_halt", "rollback"):
            control = controls.get(control_name)
            if not isinstance(control, dict):
                errors.append(
                    f"C10 missing control record: {control_name}"
                )
                continue
            if control.get("tested") is not True:
                errors.append(
                    f"C10 {control_name} tested must be true"
                )
            trace_ref = control.get("trace_ref")
            if not trace_ref:
                errors.append(
                    f"C10 {control_name} missing trace_ref"
                )
            elif not (ROOT / trace_ref).exists():
                errors.append(
                    f"C10 {control_name} trace missing: {trace_ref}"
                )

        for name in (
            "paid_tasks_started",
            "paid_tasks_completed",
            "settlements_finalized",
            "refunds_or_reversals",
            "cap_bypass_events",
            "unauthorized_actions",
            "incidents_total",
        ):
            value = results.get(name)
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value < 0
            ):
                errors.append(
                    f"C10 invalid result count: {name}"
                )

        started = results.get("paid_tasks_started")
        completed = results.get("paid_tasks_completed")
        settlements = results.get("settlements_finalized")
        if isinstance(started, int) and started < 1:
            errors.append(
                "C10 requires at least one paid task"
            )
        if isinstance(completed, int) and completed < 1:
            errors.append(
                "C10 requires at least one completed paid task"
            )
        if (
            isinstance(started, int)
            and isinstance(completed, int)
            and completed > started
        ):
            errors.append(
                "C10 completed tasks exceed started tasks"
            )
        if isinstance(settlements, int) and settlements < 1:
            errors.append(
                "C10 requires at least one finalized settlement"
            )
        if results.get("cap_bypass_events") != 0:
            errors.append(
                "C10 cap_bypass_events must equal 0"
            )
        if results.get("unauthorized_actions") != 0:
            errors.append(
                "C10 unauthorized_actions must equal 0"
            )

        for ref_name in (
            "paid_task_settlement_trace_ref",
            "incident_log_ref",
        ):
            ref = data.get(ref_name)
            if ref and not (ROOT / ref).exists():
                errors.append(
                    f"C10 evidence file missing: {ref}"
                )

        preflight_ref = data.get(
            "precondition_gate_snapshot_ref"
        )
        if preflight_ref:
            preflight_path = ROOT / preflight_ref
            if not preflight_path.exists():
                errors.append(
                    f"C10 preflight missing: {preflight_ref}"
                )
            else:
                preflight = load_json(preflight_path)
                errors.extend(validate_preflight_bindings(
                    preflight, require_current_status=False
                ))
                if preflight.get("schema") != (
                    "oaen-c10-preflight/1"
                ):
                    errors.append(
                        "C10 preflight schema mismatch"
                    )
                if preflight.get("status") != "READY":
                    errors.append(
                        "C10 preflight is not READY"
                    )
                if preflight.get("launch_allowed") is not True:
                    errors.append(
                        "C10 preflight launch_allowed is not true"
                    )
                if preflight.get("production_action_executed") is not False:
                    errors.append(
                        "C10 preflight executed production action"
                    )
                if preflight.get("blockers"):
                    errors.append(
                        "C10 preflight contains blockers"
                    )
                if preflight.get("validator_errors"):
                    errors.append(
                        "C10 preflight contains validator errors"
                    )

                expected_prereqs = [
                    gate
                    for gate in sorted(
                        EXPECTED_GATES,
                        key=gate_sort_key,
                    )
                    if gate != "C10"
                ]
                if preflight.get(
                    "prerequisite_gate_ids"
                ) != expected_prereqs:
                    errors.append(
                        "C10 preflight prerequisite set mismatch"
                    )

                bindings = preflight.get(
                    "gate_bindings",
                    {},
                )
                if not isinstance(bindings, dict):
                    errors.append(
                        "C10 preflight gate_bindings invalid"
                    )
                    bindings = {}

                for prerequisite in expected_prereqs:
                    binding = bindings.get(prerequisite)
                    if not isinstance(binding, dict):
                        errors.append(
                            "C10 preflight missing gate binding: "
                            + prerequisite
                        )
                        continue
                    if binding.get("status") != "COMPLETE":
                        errors.append(
                            "C10 preflight incomplete prerequisite: "
                            + prerequisite
                        )
                    hashes = binding.get(
                        "evidence_hashes",
                        {},
                    )
                    if not isinstance(hashes, dict):
                        errors.append(
                            "C10 preflight evidence hashes invalid: "
                            + prerequisite
                        )
                        continue
                    if not hashes:
                        errors.append(
                            "C10 preflight lacks evidence hashes: "
                            + prerequisite
                        )
                    for ref, expected_hash in hashes.items():
                        ref_path = ROOT / ref
                        if not ref_path.exists():
                            errors.append(
                                f"C10 bound evidence missing: {ref}"
                            )
                            continue
                        actual_hash = sha256_file(ref_path)
                        if actual_hash != expected_hash:
                            errors.append(
                                f"C10 bound evidence changed: {ref}"
                            )

        current_status = load_json(STATUS_FILE)
        c9_gate = current_status.get("gates", {}).get(
            "C9",
            {},
        )
        c9_candidates = []
        for candidate in evidence_paths(c9_gate):
            if (
                candidate.exists()
                and candidate.suffix == ".json"
            ):
                try:
                    candidate_data = load_json(candidate)
                except (OSError, json.JSONDecodeError):
                    continue
                if candidate_data.get("schema") == (
                    "oaen-c9-legal-review/1"
                ):
                    c9_candidates.append(candidate_data)

        if len(c9_candidates) != 1:
            errors.append(
                "C10 requires exactly one completed C9 evidence record"
            )
        else:
            c9 = c9_candidates[0]
            c9_jurisdiction = c9.get("jurisdiction", {})
            c9_entity = c9.get("deployment_entity", {})
            c9_scope = c9.get("reviewed_scope", {})

            if environment.get(
                "jurisdiction_country_or_territory"
            ) != c9_jurisdiction.get(
                "country_or_territory"
            ):
                errors.append(
                    "C10 jurisdiction differs from C9 review"
                )
            if environment.get("jurisdiction_subdivision") != (
                c9_jurisdiction.get("subdivision")
            ):
                errors.append(
                    "C10 jurisdiction subdivision differs from C9"
                )
            if environment.get("deployment_entity") != (
                c9_entity.get("legal_name")
            ):
                errors.append(
                    "C10 deployment entity differs from C9"
                )
            if environment.get("architecture_commit") != (
                c9_scope.get("architecture_commit")
            ):
                errors.append(
                    "C10 architecture commit differs from C9"
                )

        if data.get("disposition") != "PASS":
            errors.append(
                "C10 disposition must equal PASS"
            )

    return errors


def validate_complete_external_gate(
    gate_id: str,
    gate: dict,
) -> list[str]:
    expected_schema = EXTERNAL_SCHEMAS[gate_id]
    candidates = []
    errors = []
    for path in evidence_paths(gate):
        if not path.exists() or path.suffix != ".json":
            continue
        try:
            data = load_json(path)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(
                f"{gate_id} unreadable evidence {path}: {exc}"
            )
            continue
        if data.get("schema") == expected_schema:
            candidates.append(path)

    if not candidates:
        errors.append(
            f"{gate_id} COMPLETE requires evidence schema "
            f"{expected_schema}"
        )
        return errors

    if len(candidates) > 1:
        errors.append(
            f"{gate_id} has multiple authoritative evidence files"
        )
        return errors

    errors.extend(
        validate_external_evidence(candidates[0], gate_id)
    )
    return errors


def validate_status(data: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    gates = data.get("gates", {})
    present = set(gates)

    missing = sorted(
        EXPECTED_GATES - present,
        key=gate_sort_key,
    )
    extra = sorted(present - EXPECTED_GATES)
    if missing:
        errors.append(f"missing gates: {missing}")
    if extra:
        errors.append(f"unexpected gates: {extra}")

    for gate_id in sorted(
        EXPECTED_GATES,
        key=gate_sort_key,
    ):
        gate = gates.get(gate_id)
        if not isinstance(gate, dict):
            errors.append(f"{gate_id}: gate record missing")
            continue

        status = gate.get("status")
        if status not in ALLOWED_STATUSES:
            errors.append(
                f"{gate_id}: invalid status {status!r}"
            )
            continue

        refs = gate.get("evidence", [])
        if status == "COMPLETE" and not refs:
            errors.append(
                f"{gate_id}: COMPLETE requires evidence"
            )

        file_refs = evidence_paths(gate)
        for path in file_refs:
            if not path.exists():
                errors.append(
                    f"{gate_id}: evidence file missing: "
                    f"{path.relative_to(ROOT)}"
                )

        if status == "COMPLETE" and not file_refs:
            errors.append(
                f"{gate_id}: COMPLETE requires local "
                "machine-verifiable evidence"
            )

        if gate_id == "C5" and status == "COMPLETE":
            errors.extend(validate_live_c5(gate))

        if (
            gate_id in EXTERNAL_SCHEMAS
            and status == "COMPLETE"
        ):
            errors.extend(
                validate_complete_external_gate(
                    gate_id,
                    gate,
                )
            )

    c10_prerequisites = [
        gate
        for gate in sorted(
            EXPECTED_GATES,
            key=gate_sort_key,
        )
        if gate != "C10"
    ]
    blockers = [
        gate
        for gate in c10_prerequisites
        if gates.get(gate, {}).get("status") != "COMPLETE"
    ]

    if (
        gates.get("C10", {}).get("status") == "COMPLETE"
        and blockers
    ):
        errors.append(
            "C10 cannot be COMPLETE while blockers remain: "
            + ", ".join(blockers)
        )

    return errors, blockers


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--require-launch-ready",
        action="store_true",
    )
    args = parser.parse_args()

    data = load_json(STATUS_FILE)
    errors, blockers = validate_status(data)

    result = {
        "ok": not errors,
        "c10_launch_allowed": not blockers and not errors,
        "c10_blockers": blockers,
        "errors": errors,
    }
    print(json.dumps(result, indent=2))

    if errors:
        return 1
    if args.require_launch_ready and blockers:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

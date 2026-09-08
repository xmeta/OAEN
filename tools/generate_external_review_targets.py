#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
C4_OUT = ROOT / "gates/core-pilot/C4-audit-target.json"
C9_OUT = ROOT / "gates/core-pilot/C9-legal-review-target.json"

C9_SCOPE_REFS = {
    "service_scope_ref": "OAEN.adoc",
    "data_flow_ref": "chapters/02_assurance_routing_receipts.adoc",
    "payment_flow_ref": "chapters/03_survival_and_continuity.adoc",
    "authority_model_ref": "chapters/04_compute_state_security.adoc",
    "c9_scope_ref": "legal/core-pilot/C9_REVIEW_SCOPE.adoc",
    "jurisdiction_checklist_ref": (
        "legal/core-pilot/JURISDICTION_CHECKLIST.adoc"
    ),
}


def git_output(args: list[str]) -> bytes:
    completed = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            completed.stderr.decode("utf-8", errors="replace")
        )
    return completed.stdout


def normalize_commit(commit: str) -> str:
    resolved = git_output(["rev-parse", f"{commit}^{{commit}}"])
    value = resolved.decode().strip()
    if len(value) != 40:
        raise ValueError("resolved commit is not 40 hex")
    return value


def blob(commit: str, path: str) -> bytes:
    return git_output(["show", f"{commit}:{path}"])


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_at(commit: str, path: str) -> dict:
    return json.loads(blob(commit, path).decode("utf-8"))


def build_c4(commit: str) -> dict:
    precheck_ref = "evidence/core-pilot/c4-contract-precheck.json"
    precheck_bytes = blob(commit, precheck_ref)
    precheck = json.loads(precheck_bytes.decode("utf-8"))
    if precheck.get("schema") != "oaen-c4-contract-precheck/1":
        raise ValueError("unexpected C4 precheck schema")
    if not precheck.get("precheck_pass"):
        raise ValueError("pinned C4 precheck did not pass")

    return {
        "schema": "oaen-c4-audit-target/1",
        "status": "READY_FOR_EXTERNAL_REVIEW",
        "repository": "xmeta/OAEN",
        "commit": commit,
        "contract": "OAENPolicyVault",
        "contract_source": (
            "contracts/evm/src/OAENPolicyVault.sol"
        ),
        "precheck_ref": precheck_ref,
        "precheck_sha256": sha256_bytes(precheck_bytes),
        "audit_scope_ref": "contracts/evm/AUDIT_SCOPE.adoc",
        "threat_model_ref": "contracts/evm/THREAT_MODEL.adoc",
        "severity_rubric_ref": (
            "contracts/evm/SEVERITY_RUBRIC.adoc"
        ),
        "handoff_ref": "contracts/evm/AUDIT_HANDOFF.adoc",
        "handoff_sha256": sha256_bytes(
            blob(commit, "contracts/evm/AUDIT_HANDOFF.adoc")
        ),
        "bound_source_hashes": precheck["target"][
            "source_hashes"
        ],
        "external_completion_record_template": (
            "gates/core-pilot/C4-contract-audit.example.json"
        ),
        "gate_status": "PENDING_EXTERNAL",
        "note": (
            "This target manifest identifies review material only. "
            "It is not independent audit evidence."
        ),
    }


def c9_scope_paths(commit: str) -> list[str]:
    paths = set(C9_SCOPE_REFS.values())
    tree = git_output([
        "ls-tree", "-r", "--name-only", commit, "--",
        "chapters", "appendices", "schemas", "references.adoc",
        "implementation/runtime", "docs/decisions",
    ])
    paths.update(tree.decode("utf-8").splitlines())
    return sorted(paths)


def build_c9(commit: str) -> dict:
    scope_hashes = {
        path: sha256_bytes(blob(commit, path))
        for path in c9_scope_paths(commit)
    }
    handoff_ref = "legal/core-pilot/LEGAL_REVIEW_HANDOFF.adoc"

    return {
        "schema": "oaen-c9-legal-review-target/1",
        "status": "READY_FOR_EXTERNAL_REVIEW",
        "repository": "xmeta/OAEN",
        "architecture_commit": commit,
        "reviewed_scope": {
            **C9_SCOPE_REFS,
            "scope_hashes": scope_hashes,
        },
        "handoff_ref": handoff_ref,
        "handoff_sha256": sha256_bytes(
            blob(commit, handoff_ref)
        ),
        "completion_record_template": (
            "gates/core-pilot/C9-legal-review.example.json"
        ),
        "external_facts_required": [
            "jurisdiction",
            "deployment_entity",
            "customer_user_classes",
            "service_vertical",
            "payment_settlement_rails",
            "custody_model",
            "data_categories_and_locations",
            "agent_authority_and_human_oversight",
            "qualified_legal_reviewer",
        ],
        "gate_status": "PENDING_EXTERNAL",
        "note": (
            "This target manifest identifies the technical scope. "
            "It is not a legal opinion or legal approval."
        ),
    }


def write_json(path: Path, data: dict) -> None:
    path.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def validate_c4(data: dict) -> list[str]:
    errors: list[str] = []
    if data.get("schema") != "oaen-c4-audit-target/1":
        return ["unexpected C4 audit-target schema"]

    commit = data.get("commit")
    try:
        commit = normalize_commit(commit)
    except Exception as exc:
        return [f"invalid C4 target commit: {exc}"]

    precheck_ref = data.get("precheck_ref")
    try:
        precheck_bytes = blob(commit, precheck_ref)
    except Exception as exc:
        return [f"C4 target precheck unavailable: {exc}"]

    if sha256_bytes(precheck_bytes) != data.get(
        "precheck_sha256"
    ):
        errors.append("C4 pinned precheck SHA-256 mismatch")

    precheck = json.loads(precheck_bytes.decode("utf-8"))
    if not precheck.get("precheck_pass"):
        errors.append("C4 pinned precheck is not PASS")

    expected_hashes = precheck.get("target", {}).get(
        "source_hashes", {}
    )
    if data.get("bound_source_hashes") != expected_hashes:
        errors.append(
            "C4 bound source hashes differ from pinned precheck"
        )

    for path, expected in expected_hashes.items():
        full_path = f"contracts/evm/{path}"
        try:
            actual = sha256_bytes(blob(commit, full_path))
        except Exception as exc:
            errors.append(
                f"C4 pinned source unavailable: {full_path}: {exc}"
            )
            continue
        if actual != expected:
            errors.append(
                f"C4 pinned source hash mismatch: {full_path}"
            )

    for ref_field in (
        "audit_scope_ref",
        "threat_model_ref",
        "severity_rubric_ref",
        "handoff_ref",
    ):
        ref = data.get(ref_field)
        try:
            ref_blob = blob(commit, ref)
        except Exception as exc:
            errors.append(
                f"C4 pinned reference unavailable: {ref}: {exc}"
            )
            continue
        if ref_field == "handoff_ref":
            if sha256_bytes(ref_blob) != data.get(
                "handoff_sha256"
            ):
                errors.append(
                    "C4 pinned handoff SHA-256 mismatch"
                )

    return errors


def validate_c9(data: dict) -> list[str]:
    errors: list[str] = []
    if data.get("schema") != "oaen-c9-legal-review-target/1":
        return ["unexpected C9 legal-review-target schema"]

    commit = data.get("architecture_commit")
    try:
        commit = normalize_commit(commit)
    except Exception as exc:
        return [f"invalid C9 target commit: {exc}"]

    scope = data.get("reviewed_scope", {})
    scope_hashes = scope.get("scope_hashes", {})
    expected_paths = set(c9_scope_paths(commit))
    if set(scope_hashes) != expected_paths:
        errors.append("C9 scope hash set must cover the complete specification tree")
    for ref in sorted(expected_paths - set(C9_SCOPE_REFS.values())):
        expected_hash = scope_hashes.get(ref)
        if expected_hash != sha256_bytes(blob(commit, ref)):
            errors.append(f"C9 pinned scope hash mismatch: {ref}")

    for field, expected_ref in C9_SCOPE_REFS.items():
        ref = scope.get(field)
        if ref != expected_ref:
            errors.append(
                f"C9 target ref mismatch for {field}: {ref!r}"
            )
            continue
        expected_hash = scope_hashes.get(ref)
        if not expected_hash:
            errors.append(
                f"C9 target missing scope hash: {ref}"
            )
            continue
        try:
            actual = sha256_bytes(blob(commit, ref))
        except Exception as exc:
            errors.append(
                f"C9 pinned scope unavailable: {ref}: {exc}"
            )
            continue
        if actual != expected_hash:
            errors.append(
                f"C9 pinned scope hash mismatch: {ref}"
            )

    handoff_ref = data.get("handoff_ref")
    try:
        handoff_hash = sha256_bytes(blob(commit, handoff_ref))
    except Exception as exc:
        errors.append(
            f"C9 pinned handoff unavailable: {handoff_ref}: {exc}"
        )
    else:
        if handoff_hash != data.get("handoff_sha256"):
            errors.append("C9 pinned handoff SHA-256 mismatch")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--commit",
        default="HEAD",
        help="Git commit to pin as external review target",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
    )
    args = parser.parse_args()

    if args.validate_only:
        c4 = json.loads(C4_OUT.read_text(encoding="utf-8"))
        c9 = json.loads(C9_OUT.read_text(encoding="utf-8"))
        errors = [
            *validate_c4(c4),
            *validate_c9(c9),
        ]
        print(
            json.dumps(
                {"ok": not errors, "errors": errors},
                indent=2,
            )
        )
        return 0 if not errors else 1

    commit = normalize_commit(args.commit)
    c4 = build_c4(commit)
    c9 = build_c9(commit)
    write_json(C4_OUT, c4)
    write_json(C9_OUT, c9)

    errors = [
        *validate_c4(c4),
        *validate_c9(c9),
    ]
    print(
        json.dumps(
            {
                "commit": commit,
                "c4_target": str(C4_OUT.relative_to(ROOT)),
                "c9_target": str(C9_OUT.relative_to(ROOT)),
                "ok": not errors,
                "errors": errors,
            },
            indent=2,
        )
    )
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())

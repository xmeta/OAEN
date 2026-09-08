#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
TARGET_TOOL = ROOT / "tools/generate_external_review_targets.py"
DEFAULT_OUTPUT_DIR = ROOT / "dist/external-review"
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def load_target_tool():
    spec = importlib.util.spec_from_file_location(
        "oaen_external_review_targets_package",
        TARGET_TOOL,
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


targets = load_target_tool()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_blob(commit: str, path: str) -> bytes:
    completed = subprocess.run(
        ["git", "show", f"{commit}:{path}"],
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


def git_paths(commit: str, prefix: str) -> list[str]:
    completed = subprocess.run(
        [
            "git",
            "ls-tree",
            "-r",
            "--name-only",
            commit,
            "--",
            prefix,
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr)
    return sorted(
        line.strip()
        for line in completed.stdout.splitlines()
        if line.strip()
    )


def zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=ZIP_TIMESTAMP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    return info


def write_deterministic_zip(
    output: Path,
    files: dict[str, bytes],
) -> str:
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        output,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
    ) as archive:
        for name in sorted(files):
            archive.writestr(zip_info(name), files[name])
    return sha256_bytes(output.read_bytes())


def manifest_bytes(files: dict[str, bytes]) -> bytes:
    lines = [
        f"{sha256_bytes(data)}  {name}"
        for name, data in sorted(files.items())
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def package_metadata(
    *,
    package_type: str,
    pinned_commit: str,
    target_manifest_name: str,
    target_manifest: dict,
) -> bytes:
    data = {
        "schema": "oaen-external-review-package/1",
        "package_type": package_type,
        "repository": "xmeta/OAEN",
        "pinned_commit": pinned_commit,
        "target_manifest_name": target_manifest_name,
        "target_manifest_sha256": sha256_bytes(
            json.dumps(
                target_manifest,
                indent=2,
                sort_keys=True,
            ).encode("utf-8")
            + b"\n"
        ),
        "reproducibility": {
            "source_material": (
                "git show <pinned_commit>:<path>"
            ),
            "zip_entry_timestamp": "1980-01-01T00:00:00",
            "entry_order": "lexicographic",
            "manifest": "MANIFEST.sha256",
        },
    }
    return (
        json.dumps(data, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def read_current_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def c4_package_files() -> tuple[str, dict[str, bytes]]:
    target = read_current_json(targets.C4_OUT)
    errors = targets.validate_c4(target)
    if errors:
        raise RuntimeError(
            "invalid C4 review target: " + "; ".join(errors)
        )

    commit = target["commit"]
    root = "OAEN-C4-AUDIT"
    pinned_paths = [
        "contracts/evm/src/OAENPolicyVault.sol",
        "contracts/evm/foundry.toml",
        "contracts/evm/TOOLCHAIN.lock",
        "contracts/evm/test/OAENPolicyVault.t.sol",
        "contracts/evm/test/OAENPolicyVaultReentrancy.t.sol",
        "contracts/evm/AUDIT_SCOPE.adoc",
        "contracts/evm/THREAT_MODEL.adoc",
        "contracts/evm/SEVERITY_RUBRIC.adoc",
        "contracts/evm/AUDIT_HANDOFF.adoc",
        "evidence/core-pilot/c4-contract-precheck.json",
        "gates/core-pilot/C4-contract-audit.example.json",
        "tools/install_foundry.sh",
        "tools/install_slither.sh",
        "tools/run_c4_contract_precheck.py",
    ]
    files = {
        f"{root}/{path}": git_blob(commit, path)
        for path in pinned_paths
    }

    target_bytes = (
        json.dumps(target, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    files[f"{root}/REVIEW_TARGET.json"] = target_bytes

    readme = f"""= OAEN C4 External Audit Package

Pinned repository: xmeta/OAEN
Pinned commit: {commit}

Start with:
* contracts/evm/AUDIT_HANDOFF.adoc
* REVIEW_TARGET.json
* evidence/core-pilot/c4-contract-precheck.json

This package is audit material only. It is not independent audit evidence and does not mark C4 complete.

To reproduce the automated baseline after installing the pinned toolchain:

[source,bash]
----
python3 tools/run_c4_contract_precheck.py \
  --output /tmp/c4-contract-precheck.json

diff -u \
  evidence/core-pilot/c4-contract-precheck.json \
  /tmp/c4-contract-precheck.json
----
"""
    files[f"{root}/README.adoc"] = readme.encode("utf-8")

    metadata = package_metadata(
        package_type="C4_CONTRACT_AUDIT",
        pinned_commit=commit,
        target_manifest_name="REVIEW_TARGET.json",
        target_manifest=target,
    )
    files[f"{root}/PACKAGE.json"] = metadata
    manifest_input = dict(files)
    files[f"{root}/MANIFEST.sha256"] = manifest_bytes(
        manifest_input
    )
    return commit, files


def c9_package_files() -> tuple[str, dict[str, bytes]]:
    target = read_current_json(targets.C9_OUT)
    errors = targets.validate_c9(target)
    if errors:
        raise RuntimeError(
            "invalid C9 review target: " + "; ".join(errors)
        )

    commit = target["architecture_commit"]
    root = "OAEN-C9-LEGAL-REVIEW"

    pinned_paths = {
        "OAEN.adoc",
        "references.adoc",
        "legal/core-pilot/C9_REVIEW_SCOPE.adoc",
        "legal/core-pilot/JURISDICTION_CHECKLIST.adoc",
        "legal/core-pilot/LEGAL_REVIEW_HANDOFF.adoc",
        "gates/core-pilot/C9-legal-review.example.json",
        "tools/validate_core_gates.py",
    }
    for prefix in ("chapters", "appendices", "schemas"):
        pinned_paths.update(git_paths(commit, prefix))
    pinned_paths.update(target["reviewed_scope"]["scope_hashes"])

    files = {
        f"{root}/{path}": git_blob(commit, path)
        for path in sorted(pinned_paths)
    }

    target_bytes = (
        json.dumps(target, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    files[f"{root}/REVIEW_TARGET.json"] = target_bytes

    readme = f"""= OAEN C9 External Legal Review Package

Pinned repository: xmeta/OAEN
Pinned architecture commit: {commit}

Start with:
* legal/core-pilot/LEGAL_REVIEW_HANDOFF.adoc
* legal/core-pilot/C9_REVIEW_SCOPE.adoc
* legal/core-pilot/JURISDICTION_CHECKLIST.adoc
* REVIEW_TARGET.json

The package includes the canonical OAEN specification tree at the pinned commit.

This package identifies technical/legal review scope only. It is not a legal opinion, legal advice, or C9 completion evidence.
"""
    files[f"{root}/README.adoc"] = readme.encode("utf-8")

    metadata = package_metadata(
        package_type="C9_LEGAL_REVIEW",
        pinned_commit=commit,
        target_manifest_name="REVIEW_TARGET.json",
        target_manifest=target,
    )
    files[f"{root}/PACKAGE.json"] = metadata
    manifest_input = dict(files)
    files[f"{root}/MANIFEST.sha256"] = manifest_bytes(
        manifest_input
    )
    return commit, files


def validate_zip(path: Path) -> list[str]:
    errors: list[str] = []
    with zipfile.ZipFile(path, "r") as archive:
        names = archive.namelist()
        if names != sorted(names):
            errors.append("ZIP entries are not sorted")
        roots = {name.split("/", 1)[0] for name in names}
        if len(roots) != 1:
            errors.append("ZIP must contain exactly one root")
            return errors
        root = next(iter(roots))
        manifest_name = f"{root}/MANIFEST.sha256"
        if manifest_name not in names:
            errors.append("ZIP MANIFEST.sha256 missing")
            return errors

        manifest_text = archive.read(
            manifest_name
        ).decode("utf-8")
        expected = {}
        for line in manifest_text.splitlines():
            digest, name = line.split("  ", 1)
            expected[name] = digest

        actual_names = set(names) - {manifest_name}
        if set(expected) != actual_names:
            errors.append(
                "ZIP manifest file set does not match archive"
            )

        for name, digest in expected.items():
            actual = sha256_bytes(archive.read(name))
            if actual != digest:
                errors.append(
                    f"ZIP manifest hash mismatch: {name}"
                )

        for info in archive.infolist():
            if info.date_time != ZIP_TIMESTAMP:
                errors.append(
                    f"non-deterministic ZIP timestamp: {info.filename}"
                )

    return errors


def build(output_dir: Path) -> dict:
    c4_commit, c4_files = c4_package_files()
    c9_commit, c9_files = c9_package_files()
    if c4_commit != c9_commit:
        raise RuntimeError(
            "C4 and C9 review targets pin different commits"
        )

    c4_zip = output_dir / "OAEN-C4-AUDIT.zip"
    c9_zip = output_dir / "OAEN-C9-LEGAL-REVIEW.zip"
    c4_sha = write_deterministic_zip(c4_zip, c4_files)
    c9_sha = write_deterministic_zip(c9_zip, c9_files)

    errors = [
        *validate_zip(c4_zip),
        *validate_zip(c9_zip),
    ]
    return {
        "schema": "oaen-external-review-packages/1",
        "pinned_commit": c4_commit,
        "packages": {
            "C4": {
                "path": str(c4_zip),
                "sha256": c4_sha,
            },
            "C9": {
                "path": str(c9_zip),
                "sha256": c9_sha,
            },
        },
        "ok": not errors,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
    )
    parser.add_argument(
        "--validate-zip",
        type=Path,
    )
    args = parser.parse_args()

    if args.validate_zip:
        errors = validate_zip(args.validate_zip)
        print(
            json.dumps(
                {"ok": not errors, "errors": errors},
                indent=2,
            )
        )
        return 0 if not errors else 1

    result = build(args.output_dir)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

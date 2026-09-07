#!/usr/bin/env python3
from __future__ import annotations

from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "contracts" / "evm"
DEFAULT_OUTPUT = (
    ROOT / "evidence" / "core-pilot"
    / "c4-contract-precheck.json"
)

TOOLCHAIN_LOCK = PROJECT / "TOOLCHAIN.lock"
EXPECTED_SLITHER_CHECKS = {
    "timestamp": 2,
    "low-level-calls": 1,
    "naming-convention": 3,
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(
    args: list[str],
    *,
    allowed_returncodes: set[int] = {0},
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        args,
        cwd=PROJECT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    if completed.returncode not in allowed_returncodes:
        raise RuntimeError(
            f"command failed ({completed.returncode}): "
            + " ".join(args)
            + "\n"
            + completed.stdout[-8000:]
        )
    return completed


def runtime_bytecode_size() -> int:
    output = run(
        ["forge", "inspect", "OAENPolicyVault", "deployedBytecode"]
    ).stdout.strip()
    if not output.startswith("0x"):
        raise RuntimeError("unexpected deployed bytecode output")
    return (len(output) - 2) // 2


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
    )
    args = parser.parse_args()

    errors: list[str] = []

    toolchain = json.loads(
        TOOLCHAIN_LOCK.read_text(encoding="utf-8")
    )
    expected_foundry = toolchain["foundry"]["version"]
    expected_slither = toolchain["slither"]["version"]
    expected_solidity = toolchain["solidity"]

    forge_version = run(["forge", "--version"]).stdout.splitlines()[0]
    slither_version = run(["slither", "--version"]).stdout.strip()

    if f"Version: {expected_foundry}" not in forge_version:
        errors.append(
            f"Foundry version mismatch: {forge_version}"
        )
    if slither_version != expected_slither:
        errors.append(
            f"Slither version mismatch: {slither_version}"
        )

    fmt = run(["forge", "fmt", "--check"])
    tests = run(["forge", "test", "-vv"])
    lint = run(
        [
            "forge",
            "lint",
            "src",
            "--severity",
            "high",
            "med",
            "-D",
            "warnings",
        ]
    )

    pass_count = len(
        re.findall(r"^\[PASS\]", tests.stdout, re.MULTILINE)
    )
    fail_count = len(
        re.findall(r"^\[FAIL", tests.stdout, re.MULTILINE)
    )
    fuzz_runs = [
        int(value)
        for value in re.findall(r"runs: (\d+)", tests.stdout)
    ]

    if pass_count < 1:
        errors.append("no Foundry tests executed")
    if fail_count != 0:
        errors.append(f"Foundry test failures: {fail_count}")
    if len(fuzz_runs) < 2 or min(fuzz_runs) < 256:
        errors.append(
            "expected at least two fuzz tests with >=256 runs"
        )
    if lint.stdout.strip():
        # High/medium lint should normally be silent when clean.
        errors.append(
            "Foundry high/medium lint emitted diagnostics"
        )

    with tempfile.NamedTemporaryFile(
        suffix=".json",
        delete=False,
    ) as handle:
        slither_json = Path(handle.name)
    slither_json.unlink(missing_ok=True)

    try:
        run(
            [
                "slither",
                ".",
                "--compile-force-framework",
                "foundry",
                "--exclude-dependencies",
                "--json",
                str(slither_json),
            ],
            allowed_returncodes={0, 255},
        )
        slither_data = json.loads(
            slither_json.read_text(encoding="utf-8")
        )
    finally:
        slither_json.unlink(missing_ok=True)

    detectors = (
        slither_data.get("results", {})
        .get("detectors", [])
    )
    impact_counts = Counter(
        item.get("impact") for item in detectors
    )
    check_counts = Counter(
        item.get("check") for item in detectors
    )

    if impact_counts.get("High", 0) != 0:
        errors.append("Slither High finding present")
    if impact_counts.get("Medium", 0) != 0:
        errors.append("Slither Medium finding present")
    if dict(check_counts) != EXPECTED_SLITHER_CHECKS:
        errors.append(
            "Slither finding set changed: "
            + json.dumps(
                dict(check_counts),
                sort_keys=True,
            )
        )
    if any(
        str(item.get("check", "")).startswith("reentrancy")
        for item in detectors
    ):
        errors.append("Slither reentrancy finding present")

    foundry_config = tomllib.loads(
        (PROJECT / "foundry.toml").read_text(
            encoding="utf-8"
        )
    )["profile"]["default"]

    if foundry_config["solc_version"] != expected_solidity["version"]:
        errors.append("foundry.toml solc_version differs from TOOLCHAIN.lock")
    if foundry_config["evm_version"] != expected_solidity["evm_version"]:
        errors.append("foundry.toml evm_version differs from TOOLCHAIN.lock")
    if foundry_config["optimizer"] != expected_solidity["optimizer"]:
        errors.append("foundry.toml optimizer differs from TOOLCHAIN.lock")
    if foundry_config["optimizer_runs"] != expected_solidity["optimizer_runs"]:
        errors.append("foundry.toml optimizer_runs differs from TOOLCHAIN.lock")

    bound_files = [
        "TOOLCHAIN.lock",
        "foundry.toml",
        "AUDIT_SCOPE.adoc",
        "THREAT_MODEL.adoc",
        "SEVERITY_RUBRIC.adoc",
        "src/OAENPolicyVault.sol",
        "test/OAENPolicyVault.t.sol",
        "test/OAENPolicyVaultReentrancy.t.sol",
    ]

    evidence = {
        "schema": "oaen-c4-contract-precheck/1",
        "target": {
            "contract": "OAENPolicyVault",
            "source": "contracts/evm/src/OAENPolicyVault.sol",
            "runtime_bytecode_bytes": runtime_bytecode_size(),
            "solc_version": foundry_config["solc_version"],
            "evm_version": foundry_config["evm_version"],
            "source_hashes": {
                path: sha256_file(PROJECT / path)
                for path in bound_files
            },
        },
        "toolchain": {
            "forge": forge_version,
            "slither": slither_version,
        },
        "foundry": {
            "format_pass": fmt.returncode == 0,
            "test_pass_count": pass_count,
            "test_fail_count": fail_count,
            "fuzz_test_count": len(fuzz_runs),
            "minimum_fuzz_runs": min(fuzz_runs)
            if fuzz_runs
            else 0,
            "high_medium_lint_pass": lint.returncode == 0,
        },
        "slither": {
            "finding_count": len(detectors),
            "impact_counts": {
                key: impact_counts[key]
                for key in sorted(impact_counts)
            },
            "detector_counts": {
                key: check_counts[key]
                for key in sorted(check_counts)
            },
            "expected_low_information_findings": {
                "timestamp": (
                    "Session expiry and daily accounting use "
                    "block.timestamp; no randomness or price oracle "
                    "depends on timestamp."
                ),
                "low-level-calls": (
                    "withdrawClaim pays msg.sender only after the "
                    "claim and total liability are cleared; dedicated "
                    "reentrancy test covers the interaction."
                ),
                "naming-convention": (
                    "Immutable names intentionally follow Foundry "
                    "SCREAMING_SNAKE_CASE guidance."
                ),
            },
        },
        "precheck_pass": not errors,
        "errors": errors,
        "scope_note": (
            "This is an automated pre-audit check, not an independent "
            "security audit and not C4 completion evidence."
        ),
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(evidence, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps(evidence, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())

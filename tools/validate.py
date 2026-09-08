from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "OAEN.adoc"

def resolve_file(path: Path, stack=()):
    path = path.resolve()
    if path in stack:
        raise RuntimeError(f"include cycle: {path}")
    text = path.read_text(encoding="utf-8")
    out = []
    pat = re.compile(r"^include::([^\[]+)\[\]\s*$")
    for line in text.splitlines():
        m = pat.match(line.strip())
        if not m:
            out.append(line)
            continue
        child = (path.parent / m.group(1)).resolve()
        if not child.exists():
            raise FileNotFoundError(child)
        out.append(resolve_file(child, stack + (path,)))
    return "\n".join(out) + "\n"

flat = resolve_file(MAIN)
checks = {
    "canonical_title": flat.startswith("= Open Agent Economy Network (OAEN)\n"),
    "no_public_version_metadata": re.search(r"^\*Version:\*|OAEN V[0-9]", flat, re.M) is None,
    "source_fence_even": flat.splitlines().count("----") % 2 == 0,
    "admonition_fence_even": flat.splitlines().count("====") % 2 == 0,
    "stem_fence_even": flat.splitlines().count("++++") % 2 == 0,
    "has_research_contribution_boundary": "Research Contribution Boundary" in flat,
    "has_identification_contract": "PMC Identification Contract" in flat,
    "has_support_abstention": "INSUFFICIENT_SUPPORT" in flat and "NOT_IDENTIFIED" in flat,
    "has_anytime_valid_ope": "Anytime-Valid Off-Policy Inference" in flat,
    "has_three_health_dimensions": all(x in flat for x in ("Economic Sustainability", "User Welfare", "Market Integrity")),
    "vev_not_social_welfare": "VEVをsocial welfare" in flat or "社会厚生指標ではない" in flat,
    "has_provenance_sensitivity": "ESC^-_{i,t}" in flat and "ESC^+_{i,t}" in flat,
    "has_identity_runtime_model_invariant": "Identity != Runtime != Model" in flat,
    "has_governance_state_machine": "EMERGENCY_RESTRICT" in flat and "THRESHOLD_APPROVED" in flat,
    "has_restrict_only_emergency": "authority / exposure reduction only" in flat,
    "has_systemic_risk_register": "Systemic Risk Register" in flat,
    "no_editorial_revision_metadata": re.search(r"査読結果|peer review comment|changelog|diff metadata|差分情報", flat, re.I) is None,
}
bad_controls = [(i, ord(ch)) for i, ch in enumerate(flat) if ord(ch) < 32 and ch not in "\n\r\t"]
checks["no_forbidden_control_chars"] = not bad_controls

flat = flat.rstrip() + "\n"
(ROOT / "OAEN_flat.adoc").write_text(flat, encoding="utf-8", newline="\n")
report = {"ok": all(checks.values()), "checks": checks, "forbidden_control_chars": bad_controls[:20]}
(ROOT / "OAEN_validation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
print(json.dumps(report, ensure_ascii=False, indent=2))
sys.exit(0 if report["ok"] else 1)

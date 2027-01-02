#!/usr/bin/env python3
"""Unified attack-surface, trust-boundary, and threat-model dossier generator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ast_taint import scan_repo_taint  # noqa: E402
from audit_api_contracts import audit_api_repo  # noqa: E402
from audit_iac import audit_iac_repo  # noqa: E402
from audit_licenses import _load_policy, audit_licenses  # noqa: E402
from audit_repo_posture import audit_posture  # noqa: E402
from generate_cbom import generate_cbom  # noqa: E402
from target_profiler import profile_target  # noqa: E402

SCHEMA_VERSION = "1.0.0"

SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0}

STRIDE_MAP: dict[str, str] = {
    "AST-CMD-001": "Tampering / Elevation of Privilege",
    "AST-CODE-001": "Elevation of Privilege",
    "AST-SQLI-001": "Information Disclosure / Tampering",
    "AST-DESER-001": "Elevation of Privilege",
    "AST-SSRF-001": "Information Disclosure",
    "AST-PATH-001": "Information Disclosure",
    "CBOM-BROKEN-001": "Information Disclosure / Tampering",
    "CBOM-TLS-001": "Information Disclosure",
    "CBOM-WEAK-001": "Information Disclosure",
    "API-AUTH-001": "Spoofing / Elevation of Privilege",
    "API-TLS-001": "Information Disclosure",
    "API-MASS-001": "Tampering",
    "API-LIMIT-001": "Denial of Service",
    "API-SENSITIVE-001": "Information Disclosure",
    "API-GQL-001": "Denial of Service / Information Disclosure",
    "API-GQL-002": "Elevation of Privilege",
    "IAC-K8S-PRIV-001": "Elevation of Privilege",
    "IAC-K8S-ROOT-001": "Elevation of Privilege",
    "IAC-K8S-CAP-001": "Elevation of Privilege",
    "IAC-TF-NET-001": "Information Disclosure / Tampering",
    "IAC-TF-PUB-001": "Information Disclosure",
    "IAC-TF-ENC-001": "Information Disclosure",
    "IAC-DOCK-LATEST-001": "Tampering",
    "IAC-DOCK-SECRET-001": "Information Disclosure",
    "IAC-DOCK-ADD-001": "Tampering",
}


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def generate_threat_model(repo: Path, framework: str | None = None) -> tuple[dict[str, Any], str]:
    profile = profile_target(repo, None, None, "audit_out")
    taint = scan_repo_taint(repo, include_tests=False)
    cbom, cbom_findings = generate_cbom(repo, deterministic=True, include_tests=False)
    api_findings, api_files = audit_api_repo(repo, include_tests=False)
    iac_findings, iac_files = audit_iac_repo(repo, include_tests=False)
    posture = audit_posture(repo)
    deny, warn_unk = _load_policy(repo / ".appsec.toml", None)
    licenses = audit_licenses(repo, deny=deny, warn_unknown=warn_unk)

    all_findings: list[dict[str, Any]] = []
    for src, flist in (
        ("ast_taint", taint["findings"]),
        ("cbom", cbom_findings),
        ("api_contracts", api_findings),
        ("iac", iac_findings),
        ("licenses", licenses["findings"]),
    ):
        for f in flist:
            item = dict(f)
            item["engine"] = src
            item["stride"] = STRIDE_MAP.get(str(f.get("rule_id", "")), "Tampering")
            all_findings.append(item)

    raw_risk = sum(SEVERITY_WEIGHT.get(str(f.get("severity", "info")), 0) for f in all_findings)
    posture_penalty = max(0, 100 - posture["score"]) // 2
    risk_score = min(100, raw_risk + posture_penalty)

    cbom_props = {p["name"]: int(p["value"]) for p in cbom["metadata"]["properties"]}

    mermaid_lines = [
        "flowchart LR",
        '    EXT["External Caller / PR / API"] --> APP["Target Repo: ' + repo.name + '"]',
    ]
    if profile["archetypes"]:
        mermaid_lines.append('    APP --> ARCH["Archetypes: ' + ", ".join(profile["archetypes"]) + '"]')
    if cbom["components"]:
        mermaid_lines.append(f'    APP --> CRYPTO["Crypto Assets ({len(cbom["components"])} / PQC-ready: {cbom_props["pqc_ready_count"]})"]')
    if api_files:
        mermaid_lines.append(f'    EXT --> API["API Contracts ({api_files} file(s))"]')
    if iac_files:
        mermaid_lines.append(f'    APP --> IAC["IaC Surface ({iac_files} file(s))"]')
    mermaid_md = "\n".join(mermaid_lines)

    top_5 = sorted(
        all_findings,
        key=lambda f: (-SEVERITY_WEIGHT.get(str(f.get("severity", "info")), 0), str(f.get("rule_id", "")), str(f.get("file", ""))),
    )[:5]

    dossier = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "risk_score": risk_score,
        "posture_score": posture["score"],
        "attack_surface": {
            "archetypes": profile["archetypes"],
            "frameworks": profile["frameworks"],
            "entry_points": len(profile["entry_points"]),
            "api_contract_files": api_files,
            "iac_files": iac_files,
            "python_files_taint_scanned": taint["files_scanned"],
        },
        "crypto_summary": {
            "components": len(cbom["components"]),
            **cbom_props,
        },
        "license_summary": {
            "items": licenses["inventory_count"],
            "findings": licenses["finding_count"],
        },
        "finding_count": len(all_findings),
        "top_remediations": top_5,
        "mermaid": mermaid_md,
    }

    md_lines = [
        f"# Threat Model Dossier — `{repo.name}`",
        "",
        f"- **Composite Risk Score:** `{risk_score}/100`",
        f"- **Repo Posture Score:** `{posture['score']}/100`",
        f"- **Total Findings (AST/CBOM/API/IaC/Licenses):** `{len(all_findings)}`",
        f"- **Crypto Assets:** `{len(cbom['components'])}` (quantum-vulnerable: `{cbom_props['quantum_vulnerable_count']}`, broken: `{cbom_props['broken_crypto_count']}`, PQC-ready: `{cbom_props['pqc_ready_count']}`)",
        "",
        "## Trust-Boundary Diagram",
        "",
        "```mermaid",
        mermaid_md,
        "```",
        "",
        "## Attack Surface Summary",
        "",
        f"- **Archetypes:** {', '.join(f'`{a}`' for a in profile['archetypes']) or 'none'}",
        f"- **Frameworks:** {', '.join(f'`{f}`' for f in profile['frameworks']) or 'none'}",
        f"- **Entry Points:** `{len(profile['entry_points'])}`",
        f"- **API Contract Files:** `{api_files}`",
        f"- **IaC Files:** `{iac_files}`",
        "",
        "## Top 5 Prioritized Remediations",
        "",
    ]
    if not top_5:
        md_lines.append("No high-priority findings detected.")
    else:
        for i, item in enumerate(top_5, start=1):
            md_lines.append(
                f"{i}. **[{item.get('severity', 'info').upper()}] `{item.get('rule_id')}`** ({item.get('stride')}) — {item.get('title')} (`{item.get('file', item.get('source', ''))}`)"
            )
    if framework and framework != "none":
        from map_frameworks import map_findings_to_frameworks, render_markdown  # noqa: E402

        posture_fw = map_findings_to_frameworks(all_findings, repo_name=repo.name, framework=framework)
        dossier["agentic_posture"] = {k: v for k, v in posture_fw.items() if k != "findings"}
        md_lines.append("")
        md_lines.append(render_markdown(posture_fw))
    md_lines.append("")
    return dossier, "\n".join(md_lines)


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Generate unified Markdown + JSON threat-model dossier.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out-md", required=True, help="Output Markdown dossier path.")
    parser.add_argument("--out-json", required=True, help="Output JSON dossier path.")
    parser.add_argument(
        "--framework",
        default="none",
        choices=("none", "owasp-agentic-2026", "nist-ai-ssdf", "all"),
        help="Optional OWASP Agentic / NIST AI SSDF framework posture section.",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    dossier, md = generate_threat_model(repo, framework=args.framework if args.framework != "none" else None)
    md_path = Path(args.out_md).resolve()
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(md, encoding="utf-8")

    js_path = Path(args.out_json).resolve()
    js_path.parent.mkdir(parents=True, exist_ok=True)
    js_path.write_text(json.dumps(dossier, indent=2) + "\n", encoding="utf-8")

    print(
        f"THREAT_MODEL: risk={dossier['risk_score']}/100 posture={dossier['posture_score']}/100 "
        f"findings={dossier['finding_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

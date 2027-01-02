#!/usr/bin/env python3
"""Deterministic OWASP Agentic Top 10 (2026 ASI01-ASI10) + NIST SP 800-218A (AI SSDF) posture mapper."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ast_taint import scan_repo_taint  # noqa: E402
from audit_agent_configs import audit_agent_configs  # noqa: E402
from audit_nhi import audit_nhi  # noqa: E402
from audit_workflows import audit_workflows  # noqa: E402
from export_sarif import build_sarif, to_schema_findings  # noqa: E402
from generate_aibom import generate_aibom  # noqa: E402
from mcp_audit import audit_mcp_config  # noqa: E402
from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402
from scan_secrets import scan_repo_secrets  # noqa: E402

SCHEMA_VERSION = "1.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MCP_CONFIG_NAMES = frozenset({"mcp.json", ".mcp.json", "mcp_config.json", "claude_desktop_config.json"})
STEERING_NAMES = frozenset({".cursorrules", ".windsurfrules", "agents.md", "claude.md", "skill.md", "copilot-instructions.md"})
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"})

ASI_CONTROLS: tuple[dict[str, Any], ...] = (
    {
        "id": "ASI01",
        "name": "Agent Goal Hijack",
        "nist_ai_ssdf": ("PW.7.1", "PW.8.2"),
        "ai_only": False,
        "rules": frozenset({"AGENT-UNI-001", "IDE-UNI-001", "IDE-POI-001", "MCP-POI-001", "MCP-POI-004", "MCP-POI-005", "MCP-POI-006"}),
        "engines": ("scan_rules", "audit_agent_configs", "mcp_audit"),
    },
    {
        "id": "ASI02",
        "name": "Tool Misuse & Exploitation",
        "nist_ai_ssdf": ("PO.1.2", "PW.7.2"),
        "ai_only": False,
        "rules": frozenset({"ASI-TOOL-001", "IDE-APPROVE-001", "IDE-APPROVE-002", "MCP-SCHEMA-001", "MCP-CFG-004"}),
        "engines": ("scan_rules", "audit_agent_configs", "mcp_audit"),
    },
    {
        "id": "ASI03",
        "name": "Identity & Privilege Abuse",
        "nist_ai_ssdf": ("PO.1.1", "PS.1.1"),
        "ai_only": False,
        "rules": frozenset({"AGENT-CRED-001", "IDE-EXFIL-001", "MCP-POI-002", "MCP-CFG-003", "NHI-PRIV-001", "NHI-LIFE-001", "NHI-OWNER-001", "NHI-SCOPE-001", "GHA-PERM-001", "SEC-KEY-001", "SEC-ENT-001"}),
        "engines": ("audit_nhi", "mcp_audit", "audit_workflows", "scan_secrets"),
    },
    {
        "id": "ASI04",
        "name": "Agentic Supply Chain Vulnerabilities",
        "nist_ai_ssdf": ("PS.3.1", "PW.4.1", "PW.4.4"),
        "ai_only": False,
        "rules": frozenset({"AGENT-SH-001", "AGENT-ENC-001", "AGENT-NET-001", "IDE-SETUP-001", "MCP-CFG-001", "MCP-CFG-002", "MCP-CFG-005", "MCP-RUGPULL-001", "MCP-RUGPULL-002", "MCP-UNPINNED-001", "DEP-SLOP-001", "DEP-TYPO-001", "GHA-PIN-001", "GHA-PWN-001"}),
        "engines": ("scan_rules", "audit_agent_configs", "mcp_audit", "audit_workflows", "generate_aibom"),
    },
    {
        "id": "ASI05",
        "name": "Unexpected Code Execution (RCE)",
        "nist_ai_ssdf": ("PW.5.1", "PW.8.1"),
        "ai_only": False,
        "rules": frozenset({"ASI-RCE-001", "AST-CODE-001", "AST-CMD-001", "IDE-HOOK-001", "WEB-CMD-001", "GHA-INJ-001"}),
        "engines": ("scan_rules", "ast_taint", "audit_agent_configs", "audit_workflows"),
    },
    {
        "id": "ASI06",
        "name": "Memory & Context Poisoning",
        "nist_ai_ssdf": ("PO.3.2", "PW.7.1"),
        "ai_only": True,
        "rules": frozenset({"ASI-MEM-001"}),
        "engines": ("scan_rules", "generate_aibom"),
    },
    {
        "id": "ASI07",
        "name": "Insecure Inter-Agent Communication",
        "nist_ai_ssdf": ("PW.2.1", "PW.5.1"),
        "ai_only": True,
        "rules": frozenset({"ASI-A2A-001", "API-TLS-001", "CBOM-TLS-001", "CBOM-BROKEN-001"}),
        "engines": ("scan_rules", "generate_aibom"),
    },
    {
        "id": "ASI08",
        "name": "Cascading Failures",
        "nist_ai_ssdf": ("PW.7.2", "RV.1.2"),
        "ai_only": False,
        "rules": frozenset({"ASI-LOOP-001", "API-LIMIT-001"}),
        "engines": ("scan_rules",),
    },
    {
        "id": "ASI09",
        "name": "Human-Agent Trust Exploitation",
        "nist_ai_ssdf": ("PO.5.2", "RV.1.1"),
        "ai_only": True,
        "rules": frozenset({"MCP-POI-003", "IDE-APPROVE-001", "IDE-APPROVE-002", "MCP-RUGPULL-002"}),
        "engines": ("mcp_audit", "audit_agent_configs"),
    },
    {
        "id": "ASI10",
        "name": "Rogue Agents",
        "nist_ai_ssdf": ("PO.1.3", "RV.2.1", "RV.3.3"),
        "ai_only": True,
        "rules": frozenset({"ASI-LOOP-001", "IDE-HOOK-001"}),
        "engines": ("scan_rules", "audit_nhi", "audit_agent_configs", "generate_aibom"),
    },
)

RULE_TO_ASI: dict[str, list[str]] = {}
RULE_TO_NIST: dict[str, list[str]] = {}
for _ctrl in ASI_CONTROLS:
    for _rid in _ctrl["rules"]:
        RULE_TO_ASI.setdefault(_rid, []).append(_ctrl["id"])
        for _nc in _ctrl["nist_ai_ssdf"]:
            if _nc not in RULE_TO_NIST.setdefault(_rid, []):
                RULE_TO_NIST[_rid].append(_nc)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _extract_rule_id(finding: dict[str, Any]) -> str:
    rid = str(finding.get("rule_id") or "").strip().upper()
    if rid:
        return rid
    title = str(finding.get("title") or "")
    if title.startswith("[") and "]" in title:
        return title[1 : title.index("]")].strip().upper()
    fid = str(finding.get("id") or "").strip().upper()
    if fid:
        # Strip trailing -0001 index generated by to_schema_findings()
        parts = fid.rsplit("-", 1)
        if len(parts) == 2 and parts[1].isdigit() and len(parts[1]) >= 3:
            return parts[0]
        return fid
    return ""


def _finding_file_line_cwe(finding: dict[str, Any]) -> tuple[str, int, str]:
    target = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    f = str(finding.get("file") or finding.get("source") or target.get("file") or "").replace("\\", "/")
    ln_raw = finding.get("line") or finding.get("sink_line") or target.get("line_start") or 0
    try:
        ln = int(ln_raw) if ln_raw is not None else 0
    except (TypeError, ValueError):
        ln = 0
    cwe = str(finding.get("cwe") or "").upper().strip()
    return f, ln, cwe


def _dedupe_findings(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate overlapping cross-engine findings (e.g. IDE-UNI-001 vs AGENT-UNI-001) on (file, line, cwe)."""
    seen: dict[tuple[str, int, str], dict[str, Any]] = {}
    deduped_count = 0
    passthrough: list[dict[str, Any]] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        rid = _extract_rule_id(item)
        f, ln, cwe = _finding_file_line_cwe(item)
        # Apply explicit (file, line, cwe) dedupe for overlapping Unicode rules & identical cross-engine hits
        if cwe and f and ln > 0:
            key = (f, ln, cwe)
            prev = seen.get(key)
            if prev is None:
                seen[key] = item
            else:
                prev_rid = _extract_rule_id(prev)
                # Prefer IDE-UNI-001 over AGENT-UNI-001 (richer codepoint detail)
                if rid == "IDE-UNI-001" and prev_rid == "AGENT-UNI-001":
                    seen[key] = item
                # Otherwise prefer higher severity
                elif SEVERITY_RANK.get(str(item.get("severity", "info")), 0) > SEVERITY_RANK.get(str(prev.get("severity", "info")), 0):
                    seen[key] = item
                deduped_count += 1
        else:
            passthrough.append(item)

    return list(seen.values()) + passthrough, deduped_count


def _detect_ai_surface(repo: Path, aibom: dict[str, Any] | None = None) -> bool:
    if isinstance(aibom, dict):
        if aibom.get("components") or aibom.get("services"):
            return True
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        for fname in filenames:
            low = fname.lower()
            if low in MCP_CONFIG_NAMES or low in STEERING_NAMES:
                return True
    return False


def _enrich_finding(raw: dict[str, Any]) -> dict[str, Any]:
    out = dict(raw)
    rid = _extract_rule_id(out)
    if not out.get("owasp_agentic") and rid in RULE_TO_ASI:
        out["owasp_agentic"] = RULE_TO_ASI[rid][0]
    if not out.get("nist_ai_ssdf") and rid in RULE_TO_NIST:
        out["nist_ai_ssdf"] = RULE_TO_NIST[rid][0]
    return out


def map_findings_to_frameworks(
    findings: list[dict[str, Any]],
    *,
    repo_name: str = "target-repo",
    framework: str = "all",
    has_ai_surface: bool = True,
) -> dict[str, Any]:
    """Map raw or schema-valid findings into an OWASP Agentic 2026 + NIST AI SSDF Posture Matrix."""
    suppressed_count = 0
    active: list[dict[str, Any]] = []
    for rec in findings:
        if not isinstance(rec, dict):
            continue
        if str(rec.get("status", "")).lower() == "false_positive":
            suppressed_count += 1
            continue
        active.append(_enrich_finding(rec))

    deduped, deduped_count = _dedupe_findings(active)

    matrix: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    warned = 0
    na_count = 0
    unmit_crit = 0
    unmit_high = 0

    for f in deduped:
        sev = str(f.get("severity", "info")).lower()
        if sev == "critical":
            unmit_crit += 1
        elif sev == "high":
            unmit_high += 1

    for ctrl in ASI_CONTROLS:
        cid = ctrl["id"]
        rule_set = ctrl["rules"]
        hits: list[dict[str, Any]] = []
        for f in deduped:
            rid = _extract_rule_id(f)
            explicit_asi = str(f.get("owasp_agentic") or "").upper().strip()
            if rid in rule_set or explicit_asi == cid:
                hits.append(f)

        max_sev: str | None = None
        if hits:
            max_sev = max(
                (str(h.get("severity", "info")).lower() for h in hits),
                key=lambda s: SEVERITY_RANK.get(s, 0),
            )
            if SEVERITY_RANK.get(max_sev, 0) >= SEVERITY_RANK["medium"]:
                status = "fail"
                failed += 1
            else:
                status = "warn"
                warned += 1
        elif ctrl["ai_only"] and not has_ai_surface:
            status = "not_applicable"
            na_count += 1
        else:
            status = "pass"
            passed += 1

        finding_ids = sorted({_extract_rule_id(h) for h in hits if _extract_rule_id(h)})
        matrix.append(
            {
                "control_id": cid,
                "name": ctrl["name"],
                "nist_ai_ssdf": list(ctrl["nist_ai_ssdf"]),
                "status": status,
                "finding_count": len(hits),
                "max_severity": max_sev,
                "finding_ids": finding_ids,
                "engines_checked": list(ctrl["engines"]),
            }
        )

    applicable = passed + failed + warned
    readiness_score = round((passed / applicable) * 100) if applicable > 0 else 100
    overall_status = "fail" if failed > 0 else ("warn" if warned > 0 else "pass")
    frameworks = (
        ["owasp-agentic-2026", "nist-ai-ssdf"]
        if framework == "all"
        else [framework]
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo_name,
        "frameworks": frameworks,
        "has_ai_surface": has_ai_surface,
        "overall_status": overall_status,
        "summary": {
            "controls_total": len(ASI_CONTROLS),
            "passed": passed,
            "failed": failed,
            "warned": warned,
            "not_applicable": na_count,
            "suppressed_count": suppressed_count,
            "deduped_count": deduped_count,
            "unmitigated_critical": unmit_crit,
            "unmitigated_high": unmit_high,
            "readiness_score": readiness_score,
        },
        "matrix": matrix,
        "findings": deduped,
    }


def render_markdown(posture: dict[str, Any]) -> str:
    s = posture["summary"]
    lines = [
        f"# Agentic Security Posture Matrix — `{posture['repo']}`",
        "",
        f"- **Frameworks:** {', '.join(f'`{fw}`' for fw in posture['frameworks'])}",
        f"- **Overall Status:** `{posture['overall_status'].upper()}`",
        f"- **Readiness Score:** `{s['readiness_score']}/100`",
        f"- **Controls:** `{s['passed']}` pass · `{s['warned']}` warn · `{s['failed']}` fail · `{s['not_applicable']}` n/a",
        f"- **Unmitigated:** `{s['unmitigated_critical']}` critical · `{s['unmitigated_high']}` high (deduped: `{s['deduped_count']}`, suppressed: `{s['suppressed_count']}`)",
        "",
        "| Control | Name | NIST SP 800-218A | Status | Findings | Max Severity | Rule IDs |",
        "| --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for row in posture["matrix"]:
        nist = ", ".join(row["nist_ai_ssdf"])
        rids = ", ".join(f"`{r}`" for r in row["finding_ids"]) or "—"
        lines.append(
            f"| `{row['control_id']}` | {row['name']} | {nist} | **{row['status'].upper()}** | "
            f"{row['finding_count']} | {row['max_severity'] or '—'} | {rids} |"
        )
    lines.append("")
    return "\n".join(lines)


def _collect_repo_findings(repo: Path, include_tests: bool = False) -> tuple[list[dict[str, Any]], bool]:
    all_findings: list[dict[str, Any]] = []

    # 1. Rule packs
    try:
        rel_files = _collect_files(repo, None)
        rules = _load_rule_packs("auto", None)
        cands, _supp = scan_repo(repo, repo.name, rel_files, rules, set(), include_tests=include_tests)
        all_findings.extend(cands)
    except (OSError, json.JSONDecodeError, ValueError):
        pass

    # 2. AST taint v2
    try:
        taint_rep = scan_repo_taint(repo, include_tests=include_tests, mode="inter")
        all_findings.extend(taint_rep.get("findings", []))
    except OSError:
        pass

    # 3. Agent configs (includes steering Unicode/injection + IDE hooks)
    try:
        ide_findings, _ = audit_agent_configs(repo, include_tests=include_tests)
        all_findings.extend(ide_findings)
    except OSError:
        pass

    # 4. Discovered MCP config files
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            if fname.lower() in MCP_CONFIG_NAMES:
                full = Path(dirpath) / fname
                if full.is_file() and not full.is_symlink():
                    try:
                        data = json.loads(full.read_text(encoding="utf-8-sig"))
                        if isinstance(data, dict):
                            all_findings.extend(audit_mcp_config(data, full.relative_to(repo).as_posix()))
                    except (OSError, json.JSONDecodeError):
                        pass

    # 5. NHI audit
    try:
        nhi_rep = audit_nhi(repo, include_tests=include_tests)
        all_findings.extend(nhi_rep.get("findings", []))
    except OSError:
        pass

    # 6. GitHub Actions workflows
    try:
        wf_findings, _ = audit_workflows(repo)
        all_findings.extend(wf_findings)
    except OSError:
        pass

    # 7. Secrets scanner (strictly redacted findings)
    try:
        sec_findings, _ = scan_repo_secrets(repo, include_tests=include_tests)
        all_findings.extend(sec_findings)
    except OSError:
        pass

    # 8. AIBOM surface detection
    aibom: dict[str, Any] | None = None
    try:
        aibom = generate_aibom(repo, deterministic=True, include_tests=include_tests)
    except OSError:
        aibom = None

    has_ai = _detect_ai_surface(repo, aibom)
    return all_findings, has_ai


def _load_input_findings(paths: list[Path]) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        if isinstance(data, list):
            collected.extend(x for x in data if isinstance(x, dict))
        elif isinstance(data, dict):
            for key in ("findings", "candidates"):
                if isinstance(data.get(key), list):
                    collected.extend(x for x in data[key] if isinstance(x, dict))
                    break
            else:
                collected.append(data)
    return collected


def build_repo_posture_matrix(
    repo: Path,
    *,
    framework: str = "all",
    include_tests: bool = False,
) -> tuple[dict[str, Any], str]:
    raw_findings, has_ai = _collect_repo_findings(repo, include_tests=include_tests)
    posture = map_findings_to_frameworks(
        raw_findings,
        repo_name=repo.name,
        framework=framework,
        has_ai_surface=has_ai,
    )
    return posture, render_markdown(posture)


COMPLIANCE_CONTROLS: dict[str, list[dict[str, Any]]] = {
    "soc2": [
        {"id": "CC6.1", "title": "Logical access & authentication controls", "cwes": {"CWE-287", "CWE-306", "CWE-307", "CWE-347", "CWE-639", "CWE-798", "CWE-862"}},
        {"id": "CC6.7", "title": "Encryption in transit & at rest", "cwes": {"CWE-295", "CWE-311", "CWE-312", "CWE-319", "CWE-327", "CWE-614"}},
        {"id": "CC7.1", "title": "Vulnerability management & secure coding", "cwes": {"CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-502", "CWE-918", "CWE-1336"}},
        {"id": "CC8.1", "title": "Change management & CI/CD integrity", "cwes": {"CWE-494", "CWE-506", "CWE-829", "CWE-353"}},
    ],
    "iso27001": [
        {"id": "A.8.2", "title": "Privileged access rights", "cwes": {"CWE-250", "CWE-269", "CWE-284", "CWE-862"}},
        {"id": "A.8.24", "title": "Use of cryptography", "cwes": {"CWE-208", "CWE-327", "CWE-338", "CWE-916"}},
        {"id": "A.8.28", "title": "Secure coding practices", "cwes": {"CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-120", "CWE-502"}},
        {"id": "A.8.32", "title": "Change & supply-chain management", "cwes": {"CWE-494", "CWE-506", "CWE-829"}},
    ],
    "pci-dss": [
        {"id": "Req-3.5", "title": "Protect stored cardholder/sensitive data", "cwes": {"CWE-311", "CWE-312", "CWE-359", "CWE-532", "CWE-798"}},
        {"id": "Req-4.2", "title": "Strong cryptography during transmission", "cwes": {"CWE-295", "CWE-319", "CWE-327"}},
        {"id": "Req-6.2", "title": "Bespoke software security (OWASP)", "cwes": {"CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-352", "CWE-502", "CWE-918"}},
        {"id": "Req-8.3", "title": "Strong authentication & session protection", "cwes": {"CWE-307", "CWE-347", "CWE-614", "CWE-916"}},
    ],
}


def map_compliance_evidence(findings: list[dict[str, Any]], *, repo_name: str = "target-repo", framework: str = "compliance") -> dict[str, Any]:
    """Export SOC 2 / ISO 27001 / PCI-DSS control-by-control audit readiness table with linked artifacts."""
    selected = list(COMPLIANCE_CONTROLS.keys()) if framework == "compliance" else [framework]
    controls_out: list[dict[str, Any]] = []
    passed = failed = 0
    for fw_name in selected:
        for ctrl in COMPLIANCE_CONTROLS.get(fw_name, []):
            matched_files: list[str] = []
            matched_ids: list[str] = []
            for f in findings:
                if not isinstance(f, dict):
                    continue
                cwe = str(f.get("cwe") or "").upper().strip()
                if cwe in ctrl["cwes"]:
                    target = f.get("target") if isinstance(f.get("target"), dict) else {}
                    fp = str(f.get("file") or target.get("file") or "")
                    if fp:
                        matched_files.append(fp)
                    matched_ids.append(str(f.get("rule_id") or f.get("id") or ""))
            status = "fail" if matched_ids else "pass"
            if status == "fail":
                failed += 1
            else:
                passed += 1
            controls_out.append({
                "framework": fw_name,
                "control_id": ctrl["id"],
                "title": ctrl["title"],
                "status": status,
                "finding_count": len(matched_ids),
                "linked_artifacts": sorted(set(matched_files))[:10],
                "linked_rules": sorted(set(matched_ids))[:10],
            })
    total = passed + failed
    score = int(round((passed / total) * 100)) if total else 100
    return {
        "schema_version": "1.0.0",
        "repo": repo_name,
        "framework": framework,
        "overall_status": "fail" if failed else "pass",
        "summary": {
            "readiness_score": score,
            "passed": passed,
            "warned": 0,
            "failed": failed,
            "not_applicable": 0,
            "deduped_count": 0,
        },
        "controls": controls_out,
        "findings": findings,
    }


def render_compliance_markdown(posture: dict[str, Any]) -> str:
    lines = [
        f"## Audit Readiness — {posture['repo']} ({posture['framework']})",
        "",
        f"**Score:** {posture['summary']['readiness_score']}/100 | Pass: {posture['summary']['passed']} | Fail: {posture['summary']['failed']}",
        "",
        "| Framework | Control | Title | Status | Findings | Artifacts |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for c in posture.get("controls", []):
        arts = ", ".join(f"`{a}`" for a in c["linked_artifacts"][:3]) or "-"
        lines.append(f"| {c['framework'].upper()} | {c['control_id']} | {c['title']} | {c['status'].upper()} | {c['finding_count']} | {arts} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Map findings to OWASP Agentic Top 10 (2026 ASI01-ASI10), NIST SP 800-218A, SOC 2, ISO 27001, and PCI-DSS."
    )
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument(
        "--framework",
        default="all",
        choices=("owasp-agentic-2026", "nist-ai-ssdf", "all", "soc2", "iso27001", "pci-dss", "compliance"),
        help="Target compliance framework (default: all).",
    )
    parser.add_argument(
        "--inputs",
        nargs="*",
        default=[],
        help="Optional pre-computed JSON finding files; if omitted, runs offline engines automatically.",
    )
    parser.add_argument("--include-tests", action="store_true", help="Include test/eval directories.")
    parser.add_argument("--out-json", help="Optional output JSON posture matrix path.")
    parser.add_argument("--out-md", help="Optional output Markdown posture matrix path.")
    parser.add_argument("--out-sarif", help="Optional output SARIF 2.1.0 path with ASI/NIST tags.")
    parser.add_argument("--fail-on-control-fail", action="store_true", help="Exit 2 if any control has status 'fail'.")
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any active finding meets or exceeds this severity.",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    if args.framework in ("soc2", "iso27001", "pci-dss", "compliance"):
        raw_findings = _load_input_findings([Path(p).resolve() for p in args.inputs]) if args.inputs else []
        posture = map_compliance_evidence(raw_findings, repo_name=repo.name, framework=args.framework)
        md = render_compliance_markdown(posture)
    elif args.inputs:
        raw_findings = _load_input_findings([Path(p).resolve() for p in args.inputs])
        has_ai = _detect_ai_surface(repo)
        posture = map_findings_to_frameworks(
            raw_findings,
            repo_name=repo.name,
            framework=args.framework,
            has_ai_surface=has_ai,
        )
        md = render_markdown(posture)
    else:
        posture, _ = build_repo_posture_matrix(
            repo,
            framework=args.framework,
            include_tests=bool(args.include_tests),
        )
        md = render_markdown(posture)
    if args.out_json:
        oj = Path(args.out_json).resolve()
        oj.parent.mkdir(parents=True, exist_ok=True)
        oj.write_text(json.dumps(posture, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        om = Path(args.out_md).resolve()
        om.parent.mkdir(parents=True, exist_ok=True)
        om.write_text(md, encoding="utf-8")
    if args.out_sarif:
        osar = Path(args.out_sarif).resolve()
        osar.parent.mkdir(parents=True, exist_ok=True)
        schema_recs = to_schema_findings(posture["findings"], repo.name, skill_source="framework-posture")
        sarif = build_sarif(schema_recs, category="framework-posture", framework=args.framework, framework_posture={k: v for k, v in posture.items() if k != "findings"})
        osar.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

    s = posture["summary"]
    print(
        f"POSTURE_MATRIX: framework={args.framework} status={posture['overall_status']} "
        f"score={s['readiness_score']}/100 pass={s['passed']} warn={s['warned']} "
        f"fail={s['failed']} na={s['not_applicable']} deduped={s['deduped_count']}"
    )
    if args.fail_on_control_fail and s["failed"] > 0:
        return 2
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0) >= threshold for f in posture["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

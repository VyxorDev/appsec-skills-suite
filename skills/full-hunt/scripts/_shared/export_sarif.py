#!/usr/bin/env python3
"""Export schema-validated finding JSON records to OASIS SARIF 2.1.0."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from validate_finding import DEFAULT_SCHEMA_PATH, load_json, validate_finding  # noqa: E402

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "appsec-skills-suite"
TOOL_VERSION = "3.0.0"
TOOL_INFO_URI = "https://github.com/VyxorDev/appsec-skills-suite"

CONFIDENCE_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}

SEVERITY_TO_SECURITY_SCORE: dict[str, str] = {
    "info": "1.0",
    "low": "3.5",
    "medium": "5.5",
    "high": "8.0",
    "critical": "9.5",
}

SEVERITY_TO_LEVEL: dict[str, str] = {
    "info": "note",
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}


def _normalize_posix_uri(raw_path: str, fallback_repo: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned or fallback_repo or "unknown"


def _fingerprint(rule_id: str, uri: str, line_start: int | None, symbol: str | None, finding_id: str) -> str:
    basis = f"{rule_id}:{uri}:{line_start or 0}:{symbol or ''}:{finding_id}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:32]


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "medium").lower().strip()
    return val if val in SEVERITY_TO_LEVEL else "medium"


def to_schema_findings(
    records: list[dict[str, Any]],
    repo_name: str,
    skill_source: str = "scan-rules",
    default_category: str = "security-finding",
) -> list[dict[str, Any]]:
    """Convert raw engine findings (mcp_audit, audit_agent_configs, audit_nhi, ast_taint, etc.) into schema-valid records."""
    out: list[dict[str, Any]] = []
    for idx, raw in enumerate(records, start=1):
        if not isinstance(raw, dict):
            continue
        # Already schema-shaped?
        if {"schema_version", "id", "target", "evidence", "chain_links", "scrubbed"} <= set(raw.keys()):
            out.append(raw)
            continue
        rule_id = str(raw.get("rule_id") or raw.get("id") or f"FIND-{idx:04d}")
        title = str(raw.get("title") or rule_id)
        sev = _normalize_severity(raw.get("severity"))
        file_val = str(raw.get("file") or raw.get("source") or "").replace("\\", "/")
        line_raw = raw.get("line") or raw.get("sink_line") or raw.get("line_start")
        line_int = line_raw if isinstance(line_raw, int) and not isinstance(line_raw, bool) and line_raw >= 1 else None
        symbol = raw.get("symbol") or raw.get("subject") or raw.get("scope")
        symbol_str = str(symbol) if symbol is not None and str(symbol).strip() else None
        summary = str(raw.get("detail") or raw.get("description") or title)
        rec: dict[str, Any] = {
            "schema_version": "0.3.0",
            "id": f"{rule_id}-{idx:04d}",
            "title": title,
            "skill_source": skill_source,
            "category": str(raw.get("category") or rule_id.lower() or default_category),
            "severity": sev,
            "confidence": str(raw.get("confidence", "high")) if str(raw.get("confidence", "high")) in ("low", "medium", "high") else "high",
            "status": "lead",
            "target": {
                "repo": repo_name or "target-repo",
                "commit": "",
                "file": file_val,
                "line_start": line_int,
                "line_end": line_int,
                "symbol": symbol_str,
            },
            "evidence": {
                "summary": summary,
                "repro_command": None,
                "observed_output": None,
                "patch_reference": None,
            },
            "chain_links": [],
            "scrubbed": False,
        }
        if raw.get("cwe"):
            rec["cwe"] = str(raw["cwe"])
        if raw.get("owasp"):
            rec["owasp"] = str(raw["owasp"])
        if raw.get("owasp_agentic"):
            rec["owasp_agentic"] = str(raw["owasp_agentic"])
        if raw.get("nist_ai_ssdf"):
            rec["nist_ai_ssdf"] = str(raw["nist_ai_ssdf"])
        if raw.get("nhi_id"):
            rec["nhi_id"] = str(raw["nhi_id"])
        if raw.get("reachability") in ("reachable", "dev-only", "unused", "unknown"):
            rec["reachability"] = raw["reachability"]
        if raw.get("remediation"):
            rec["remediation"] = str(raw["remediation"])
        out.append(rec)
    return out


def build_sarif(
    findings: list[dict[str, Any]],
    category: str = "appsec-skills-suite",
    framework: str = "none",
    framework_posture: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    rule_max_score: dict[str, float] = {}
    results: list[dict[str, Any]] = []
    norm_category = (category or "appsec-skills-suite").strip().rstrip("/")

    for rec in findings:
        skill_source = rec["skill_source"]
        category_tag = rec["category"]
        severity = rec["severity"]
        rule_id = f"{skill_source}/{category_tag}"
        score_str = SEVERITY_TO_SECURITY_SCORE[severity]
        score_val = float(score_str)

        cwe = rec.get("cwe") or rec.get("evidence", {}).get("cwe") or ""
        owasp_ag = rec.get("owasp_agentic") or rec.get("evidence", {}).get("owasp_agentic") or ""
        nist_ssdf = rec.get("nist_ai_ssdf") or rec.get("evidence", {}).get("nist_ai_ssdf") or ""
        remediation = rec.get("remediation") or rec.get("evidence", {}).get("summary", "")

        if rule_id not in rules_by_id:
            tags = ["security", skill_source, category_tag]
            if isinstance(cwe, str) and cwe.upper().startswith("CWE-"):
                tags.append(f"external/cwe/{cwe.lower()}")
            if isinstance(owasp_ag, str) and owasp_ag.upper().startswith("ASI"):
                tags.append(f"owasp/agentic/{owasp_ag.upper()}")
            if isinstance(nist_ssdf, str) and nist_ssdf.strip():
                for ctrl in [c.strip() for c in nist_ssdf.split(",") if c.strip()]:
                    tags.append(f"nist/ai-ssdf/{ctrl.upper()}")
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"{skill_source}: {category_tag}"},
                "help": {"text": str(remediation), "markdown": f"**Remediation:** {remediation}"},
                "properties": {
                    "security-severity": score_str,
                    "tags": tags,
                },
            }
            rule_max_score[rule_id] = score_val
        else:
            existing_tags = rules_by_id[rule_id]["properties"]["tags"]
            if isinstance(owasp_ag, str) and owasp_ag.upper().startswith("ASI"):
                t = f"owasp/agentic/{owasp_ag.upper()}"
                if t not in existing_tags:
                    existing_tags.append(t)
            if isinstance(nist_ssdf, str) and nist_ssdf.strip():
                for ctrl in [c.strip() for c in nist_ssdf.split(",") if c.strip()]:
                    t = f"nist/ai-ssdf/{ctrl.upper()}"
                    if t not in existing_tags:
                        existing_tags.append(t)
            if score_val > rule_max_score[rule_id]:
                rules_by_id[rule_id]["properties"]["security-severity"] = score_str
                rule_max_score[rule_id] = score_val

        target = rec["target"]
        evidence = rec["evidence"]
        uri = _normalize_posix_uri(target["file"], target["repo"])
        line_start = target.get("line_start")
        line_end = target.get("line_end")

        physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if isinstance(line_start, int) and not isinstance(line_start, bool) and line_start >= 1:
            region: dict[str, int] = {"startLine": line_start}
            if (
                isinstance(line_end, int)
                and not isinstance(line_end, bool)
                and line_end >= line_start
            ):
                region["endLine"] = line_end
            physical["region"] = region

        msg_text = f"{rec['title']} — {evidence['summary']}"
        result_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "level": SEVERITY_TO_LEVEL[severity],
            "message": {"text": msg_text},
            "locations": [{"physicalLocation": physical}],
            "partialFingerprints": {
                "primaryLocationLineHash": _fingerprint(
                    rule_id, uri, line_start, target.get("symbol"), rec["id"]
                )
            },
            "properties": {
                "finding_id": rec["id"],
                "skill_source": skill_source,
                "confidence": rec["confidence"],
                "status": rec["status"],
                "scrubbed": rec["scrubbed"],
                "chain_links": list(rec["chain_links"]),
            },
        }
        results.append(result_obj)

    run_obj: dict[str, Any] = {
        "automationDetails": {"id": f"{norm_category}/"},
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "informationUri": TOOL_INFO_URI,
                "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
            }
        },
        "results": results,
    }
    if framework_posture is not None:
        run_obj["properties"] = {"framework_posture": framework_posture}
    elif framework and framework != "none":
        run_obj["properties"] = {"framework": framework}

    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA_URI,
        "runs": [run_obj],
    }


def build_pr_review_comments(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build GitHub PR inline review comment payloads with concise remediation notes."""
    comments: list[dict[str, Any]] = []
    for rec in findings:
        target = rec.get("target") if isinstance(rec.get("target"), dict) else {}
        path = _normalize_posix_uri(str(target.get("file") or ""), "")
        line_no = target.get("line_start") or rec.get("line")
        if not path or path == "unknown" or not isinstance(line_no, int) or isinstance(line_no, bool) or line_no < 1:
            continue
        sev = str(rec.get("severity", "medium")).upper()
        conf = str(rec.get("confidence", "high")).lower()
        title = str(rec.get("title") or rec.get("id") or "Security finding")
        remediation = str(
            rec.get("remediation")
            or (rec.get("evidence") or {}).get("summary")
            or "Review and remediate this finding."
        ).strip()
        cwe = str(rec.get("cwe") or "").strip()
        meta = f" ({cwe})" if cwe else ""
        body = f"**[{sev} | conf:{conf}]** {title}{meta}\n\nRemediation: {remediation}"
        comments.append(
            {
                "path": path,
                "line": line_no,
                "side": "RIGHT",
                "severity": sev.lower(),
                "confidence": conf,
                "body": body,
            }
        )
    return comments


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate finding JSON and export OASIS SARIF 2.1.0."
    )
    parser.add_argument("--input", required=True, help="Input finding JSON file (object or array).")
    parser.add_argument("--output", required=True, help="Output SARIF 2.1.0 file path.")
    parser.add_argument("--category", default="appsec-skills-suite", help="SARIF automationDetails.id category (default: appsec-skills-suite).")
    parser.add_argument(
        "--emit-pr-comments",
        default="",
        help="Optional output JSON path for GitHub PR inline review comments.",
    )
    parser.add_argument(
        "--framework",
        default="none",
        choices=("none", "owasp-agentic-2026", "nist-ai-ssdf", "all"),
        help="Optional compliance framework tag/posture enrichment.",
    )
    parser.add_argument(
        "--min-confidence",
        default="low",
        choices=("low", "medium", "high"),
        help="Filter exported SARIF results and PR comments to findings meeting this confidence level (default: low).",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    output_path = Path(args.output)
    if not input_path.is_file():
        print(f"FAIL: input file not found: {input_path}", file=sys.stderr)
        return 1

    try:
        schema = load_json(DEFAULT_SCHEMA_PATH)
        data = load_json(input_path)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: could not load JSON: {exc}", file=sys.stderr)
        return 1

    if isinstance(data, dict):
        records = [data]
        errors = validate_finding(data, schema, "$")
    elif isinstance(data, list):
        records = data
        errors = []
        for idx, item in enumerate(data):
            errors.extend(validate_finding(item, schema, f"$[{idx}]"))
    else:
        print("FAIL: input JSON must be a finding object or array of finding objects", file=sys.stderr)
        return 1

    if errors:
        print(f"FAIL: {input_path} failed schema validation ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    min_conf_rank = CONFIDENCE_RANK.get(args.min_confidence, 1)
    if min_conf_rank > 1:
        records = [
            rec
            for rec in records
            if CONFIDENCE_RANK.get(str(rec.get("confidence", "high")).lower(), 2) >= min_conf_rank
        ]

    posture_obj: dict[str, Any] | None = None
    if args.framework != "none":
        try:
            from map_frameworks import map_findings_to_frameworks  # noqa: E402

            posture_obj = map_findings_to_frameworks(records, framework=args.framework)
        except ImportError:
            posture_obj = None

    sarif = build_sarif(records, category=args.category, framework=args.framework, framework_posture=posture_obj)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    if args.emit_pr_comments:
        comments = build_pr_review_comments(records)
        comments_path = Path(args.emit_pr_comments).resolve()
        comments_path.parent.mkdir(parents=True, exist_ok=True)
        comments_path.write_text(json.dumps(comments, indent=2) + "\n", encoding="utf-8")
    rule_count = len(sarif["runs"][0]["tool"]["driver"]["rules"])
    print(f"EXPORTED: rules={rule_count} results={len(records)} out={output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

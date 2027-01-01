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
TOOL_VERSION = "2.6.0"
TOOL_INFO_URI = "https://github.com/VyxorDev/appsec-skills-suite"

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


def build_sarif(findings: list[dict[str, Any]], category: str = "appsec-skills-suite") -> dict[str, Any]:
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
        remediation = rec.get("remediation") or rec.get("evidence", {}).get("summary", "")

        if rule_id not in rules_by_id:
            tags = ["security", skill_source, category_tag]
            if isinstance(cwe, str) and cwe.upper().startswith("CWE-"):
                tags.append(f"external/cwe/{cwe.lower()}")
            if isinstance(owasp_ag, str) and owasp_ag.upper().startswith("ASI"):
                tags.append(f"owasp/agentic/{owasp_ag.upper()}")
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
        elif score_val > rule_max_score[rule_id]:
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

    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA_URI,
        "runs": [
            {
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
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate finding JSON and export OASIS SARIF 2.1.0."
    )
    parser.add_argument("--input", required=True, help="Input finding JSON file (object or array).")
    parser.add_argument("--output", required=True, help="Output SARIF 2.1.0 file path.")
    parser.add_argument("--category", default="appsec-skills-suite", help="SARIF automationDetails.id category (default: appsec-skills-suite).")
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

    sarif = build_sarif(records, category=args.category)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    rule_count = len(sarif["runs"][0]["tool"]["driver"]["rules"])
    print(f"EXPORTED: rules={rule_count} results={len(records)} out={output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

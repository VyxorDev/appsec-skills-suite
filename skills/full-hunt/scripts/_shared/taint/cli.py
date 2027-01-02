"""CLI entrypoint for the AST taint analyzer subpackage."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .python_ast import scan_repo_taint
from .python_semantics import run_semantic_checks
from .types import DEFAULT_MAX_DEPTH, SEVERITY_RANK, SHARED_DIR, _dedupe_findings, _utf8_stdio


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Deterministic Python AST inter-procedural taint scanner (v2).")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--mode", default="inter", choices=("inter", "intra"), help="Analysis mode (default: inter).")
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, help="Max inter-procedural hop depth (default: 6).")
    parser.add_argument(
        "--semantic",
        action="store_true",
        help="Include semantic checks (value-range, fail-open, dead-san, crypto-SM, sibling guards, tool-taint, shadow-deps).",
    )
    parser.add_argument("--out", help="Optional output report path.")
    parser.add_argument("--format", default="json", choices=("json", "sarif"), help="Output report format (default: json).")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/fixtures/ and test dirs.")
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds this severity (default: none).",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    report = scan_repo_taint(repo, include_tests=bool(args.include_tests), mode=args.mode, max_depth=args.max_depth)
    if args.semantic:
        sem = run_semantic_checks(repo, include_tests=bool(args.include_tests))
        report["semantic_finding_count"] = sem["finding_count"]
        report["findings"] = _dedupe_findings(report["findings"] + sem["findings"])
        report["finding_count"] = len(report["findings"])
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "sarif":
            if str(SHARED_DIR) not in sys.path:
                sys.path.insert(0, str(SHARED_DIR))
            from export_sarif import build_sarif, to_schema_findings  # noqa: E402

            schema_recs = to_schema_findings(report["findings"], repo.name, skill_source="ast-taint")
            sarif = build_sarif(schema_recs, category="ast-taint")
            out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
        else:
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"AST_TAINT: mode={report['mode']} files={report['files_scanned']} fns={report['functions_indexed']} "
        f"findings={report['finding_count']} syntax_errors={report['syntax_errors_skipped']} suppressed={report['suppressed_count']}"
    )
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0

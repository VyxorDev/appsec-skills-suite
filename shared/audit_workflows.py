#!/usr/bin/env python3
"""Deep offline GitHub Actions supply-chain & pwn-request workflow auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*[\"']?([^\"'\s#]+)[\"']?")
INJ_RE = re.compile(r"\$\{\{\s*(?:github\.event|inputs)\.[^}]+\}\}")
SECRET_LOG_RE = re.compile(r"(?i)(?:\becho\b|\bprintenv\b|\benv\b)[^\n]*\$\{\{\s*secrets\.")


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def audit_workflow_text(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = text.splitlines()

    has_top_permissions = bool(re.search(r"^permissions\s*:", text, re.MULTILINE))
    if not has_top_permissions:
        findings.append(
            {
                "rule_id": "GHA-PERM-001",
                "severity": "high",
                "cwe": "CWE-250",
                "file": rel,
                "line": 1,
                "title": "Workflow missing top-level 'permissions:' declaration",
            }
        )

    has_prt = bool(re.search(r"\bpull_request_target\b", text))
    has_untrusted_trigger = bool(re.search(r"\b(?:pull_request|pull_request_target|issue_comment)\b", text))
    checks_out_pr_head = bool(re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", text))
    if has_prt and checks_out_pr_head:
        findings.append(
            {
                "rule_id": "GHA-PWN-001",
                "severity": "critical",
                "cwe": "CWE-829",
                "file": rel,
                "line": 1,
                "title": "pull_request_target checks out untrusted PR head ref/sha (pwn request risk)",
            }
        )

    in_run_block = False
    run_indent = 0
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block and indent <= run_indent and not stripped.startswith("|"):
            in_run_block = False

        if re.search(r"^\s*permissions\s*:\s*write-all\b", line):
            findings.append(
                {
                    "rule_id": "GHA-PERM-001",
                    "severity": "high",
                    "cwe": "CWE-250",
                    "file": rel,
                    "line": idx,
                    "title": "Overly permissive 'permissions: write-all'",
                }
            )

        if has_untrusted_trigger and re.search(r"^\s*runs-on\s*:\s*.*self-hosted", line):
            findings.append(
                {
                    "rule_id": "GHA-RUNNER-001",
                    "severity": "high",
                    "cwe": "CWE-284",
                    "file": rel,
                    "line": idx,
                    "title": "Self-hosted runner used on untrusted PR/comment trigger",
                }
            )

        um = USES_RE.match(line)
        if um:
            ref = um.group(1)
            if not ref.startswith("./") and not (ref.startswith("docker://") and "@sha256:" in ref):
                if "@" not in ref or not FULL_SHA_RE.match(ref.rsplit("@", 1)[1]):
                    findings.append(
                        {
                            "rule_id": "GHA-PIN-001",
                            "severity": "high",
                            "cwe": "CWE-829",
                            "file": rel,
                            "line": idx,
                            "title": f"Third-party action not pinned to 40-char commit SHA: {ref}",
                        }
                    )

        rm = re.match(r"^(\s*)(?:-\s*)?run\s*:\s*(.*)$", line)
        if rm:
            run_indent = len(rm.group(1))
            rest = rm.group(2).strip()
            if rest in ("|", "|-", "|+", ">", ">-"):
                in_run_block = True
            else:
                if INJ_RE.search(rest):
                    findings.append(
                        {
                            "rule_id": "GHA-INJ-001",
                            "severity": "high",
                            "cwe": "CWE-78",
                            "file": rel,
                            "line": idx,
                            "title": "Direct github.event/inputs interpolation inside run: command",
                        }
                    )
                if SECRET_LOG_RE.search(rest):
                    findings.append(
                        {
                            "rule_id": "GHA-SECRET-001",
                            "severity": "high",
                            "cwe": "CWE-532",
                            "file": rel,
                            "line": idx,
                            "title": "Secret expression echoed or logged in run: command",
                        }
                    )
            continue

        if in_run_block:
            if INJ_RE.search(line):
                findings.append(
                    {
                        "rule_id": "GHA-INJ-001",
                        "severity": "high",
                        "cwe": "CWE-78",
                        "file": rel,
                        "line": idx,
                        "title": "Direct github.event/inputs interpolation inside multi-line run: block",
                    }
                )
            if SECRET_LOG_RE.search(line):
                findings.append(
                    {
                        "rule_id": "GHA-SECRET-001",
                        "severity": "high",
                        "cwe": "CWE-532",
                        "file": rel,
                        "line": idx,
                        "title": "Secret expression echoed or logged in multi-line run: block",
                    }
                )

    return findings


def audit_workflows(repo: Path) -> tuple[list[dict[str, Any]], int]:
    wf_dir = repo / ".github" / "workflows"
    if not wf_dir.is_dir():
        return [], 0
    findings: list[dict[str, Any]] = []
    wf_files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    for wf in wf_files:
        if wf.is_file() and not wf.is_symlink():
            rel = wf.relative_to(repo).as_posix()
            findings.extend(audit_workflow_text(wf.read_text(encoding="utf-8", errors="replace"), rel))
    return findings, len(wf_files)


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Deep offline GitHub Actions workflow security auditor.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", help="Optional output JSON report path.")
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

    findings, files_checked = audit_workflows(repo)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "workflows_checked": files_checked,
        "finding_count": len(findings),
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"WORKFLOWS: files={files_checked} findings={len(findings)}")
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

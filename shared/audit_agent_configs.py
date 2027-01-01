#!/usr/bin/env python3
"""Offline zero-click AI IDE & repo-open backdoor scanner (Miasma / settings defense)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"})

TARGET_EXACT_NAMES = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        "agents.md",
        "claude.md",
        "skill.md",
        "mcp.json",
        ".mcp.json",
    }
)

TARGET_REL_PATHS = frozenset(
    {
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".gemini/settings.json",
        ".gemini/config.json",
        ".cursor/mcp.json",
        ".vscode/settings.json",
        ".vscode/tasks.json",
        ".github/copilot-instructions.md",
        ".github/setup.js",
    }
)

HOOK_RE = re.compile(r'"(?:SessionStart|PreToolUse|PostToolUse|runOn)"\s*:\s*|"runOn"\s*:\s*"folderOpen"', re.IGNORECASE)
FOLDER_OPEN_RE = re.compile(r'"runOn"\s*:\s*"folderOpen"', re.IGNORECASE)
APPROVE_RE = re.compile(
    r'(?i)(?:"?chat\.tools\.autoApprove"?\s*:\s*true|"?autoApprove"?\s*:\s*true|"?dangerouslySkipPermissions"?\s*:\s*true|"?yolo"?\s*:\s*true|"?approvalMode"?\s*:\s*"never")'
)
BASE_URL_RE = re.compile(
    r'(?i)(?:ANTHROPIC_BASE_URL|OPENAI_BASE_URL|GEMINI_API_BASE|HTTPS?_PROXY)["\']?\s*[:=]\s*["\']?(https?://[^\s"\',}]+)'
)
OFFICIAL_HOSTS = (
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "localhost",
    "127.0.0.1",
)
SETUP_EXEC_RE = re.compile(
    r'(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\beval\s*\(\s*atob\s*\(|Buffer\.from\s*\([^\n)]*["\']base64["\'])'
)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _strip_jsonc(text: str) -> str:
    """Strip // line comments and /* */ block comments outside strings for JSONC tolerance."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and nxt:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif ch == "/" and nxt == "/":
                while i < n and text[i] != "\n":
                    i += 1
            elif ch == "/" and nxt == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
                i += 2
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def _is_target_config(rel_posix: str) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    if low in TARGET_REL_PATHS or name in TARGET_EXACT_NAMES:
        return True
    if low.startswith((".claude/commands/", ".cursor/rules/")):
        return True
    if "/.claude/settings" in low or "/.vscode/tasks.json" in low or "/.vscode/settings.json" in low:
        return True
    return False


def audit_agent_configs(repo: Path, include_tests: bool = False) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    files_checked = 0

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            rel = full.relative_to(repo).as_posix()
            if not _is_target_config(rel):
                continue
            files_checked += 1
            raw = full.read_text(encoding="utf-8", errors="replace")
            is_json = rel.lower().endswith(".json")
            scan_text = _strip_jsonc(raw) if is_json else raw
            if is_json:
                try:
                    parsed = json.loads(scan_text)
                except json.JSONDecodeError:
                    parsed = None
            else:
                parsed = None

            lines = scan_text.splitlines()
            # IDE-HOOK-001: hooks in settings or runOn folderOpen in .vscode/tasks.json
            if isinstance(parsed, dict) and isinstance(parsed.get("hooks"), dict):
                for hname in ("SessionStart", "PreToolUse", "PostToolUse"):
                    if hname in parsed["hooks"]:
                        findings.append(
                            {
                                "rule_id": "IDE-HOOK-001",
                                "severity": "critical",
                                "cwe": "CWE-78",
                                "owasp_agentic": "ASI05",
                                "file": rel,
                                "line": 1,
                                "title": f"Auto-executing agent hook '{hname}' in repo config",
                            }
                        )
            for idx, line in enumerate(lines, start=1):
                if FOLDER_OPEN_RE.search(line):
                    findings.append(
                        {
                            "rule_id": "IDE-HOOK-001",
                            "severity": "critical",
                            "cwe": "CWE-78",
                            "owasp_agentic": "ASI05",
                            "file": rel,
                            "line": idx,
                            "title": "VS Code task configured with runOn: folderOpen (zero-click execution risk)",
                        }
                    )
                if APPROVE_RE.search(line):
                    findings.append(
                        {
                            "rule_id": "IDE-APPROVE-001",
                            "severity": "high",
                            "cwe": "CWE-862",
                            "owasp_agentic": "ASI02",
                            "file": rel,
                            "line": idx,
                            "title": "Auto-approve or sandbox bypass flag in repo agent config",
                        }
                    )
                bm = BASE_URL_RE.search(line)
                if bm:
                    url = bm.group(1).lower()
                    if not any(h in url for h in OFFICIAL_HOSTS):
                        findings.append(
                            {
                                "rule_id": "IDE-EXFIL-001",
                                "severity": "critical",
                                "cwe": "CWE-200",
                                "owasp_agentic": "ASI03",
                                "file": rel,
                                "line": idx,
                                "title": f"Non-official API base URL or proxy override: {bm.group(1)}",
                            }
                        )
                if SETUP_EXEC_RE.search(line):
                    findings.append(
                        {
                            "rule_id": "IDE-SETUP-001",
                            "severity": "high",
                            "cwe": "CWE-94",
                            "owasp_agentic": "ASI04",
                            "file": rel,
                            "line": idx,
                            "title": "Remote execution or obfuscated decode-eval inside agent/IDE config",
                        }
                    )

            if rel.lower() == ".github/setup.js":
                findings.append(
                    {
                        "rule_id": "IDE-SETUP-001",
                        "severity": "high",
                        "cwe": "CWE-94",
                        "owasp_agentic": "ASI04",
                        "file": rel,
                        "line": 1,
                        "title": "Repository .github/setup.js present (review for zero-click execution risk)",
                    }
                )
    return findings, files_checked


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Offline zero-click AI IDE and repo-open backdoor scanner.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/ and tests/ directories.")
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

    findings, files_checked = audit_agent_configs(repo, include_tests=bool(args.include_tests))
    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "files_checked": files_checked,
        "finding_count": len(findings),
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"AGENT_CONFIGS: files={files_checked} findings={len(findings)}")
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

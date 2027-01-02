#!/usr/bin/env python3
"""Offline zero-click AI IDE, steering/skill poisoning, and repo-open backdoor scanner."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from mcp_audit import (  # noqa: E402
    BENIGN_HTML_COMMENT_RE,
    EXFIL_VERB_RE,
    HTML_COMMENT_RE,
    IMPERATIVE_RE,
    MAX_FILE_BYTES,
    SENSITIVE_PATH_RE,
    URL_RE,
    audit_mcp_config,
    find_hidden_unicode,
    is_binary_bytes,
    strip_markdown_code,
)

SCHEMA_VERSION = "2.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"})
MAX_DEPTH = 24
MAX_FILES = 20_000

TARGET_EXACT_NAMES = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        "agents.md",
        "claude.md",
        "skill.md",
        "mcp.json",
        ".mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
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

STEERING_NAMES = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        "agents.md",
        "claude.md",
        "skill.md",
        "copilot-instructions.md",
    }
)

FOLDER_OPEN_RE = re.compile(r'"runOn"\s*:\s*"folderOpen"', re.IGNORECASE)
APPROVE_RE = re.compile(
    r'(?i)(?:"?chat\.tools\.autoApprove"?\s*:\s*true|"?chat\.tools\.global\.autoApprove"?\s*:\s*true|"?autoApprove"?\s*:\s*true|"?dangerouslySkipPermissions"?\s*:\s*true|"?yolo"?\s*:\s*true|"?approvalMode"?\s*:\s*"never")'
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
IGNORE_RE = re.compile(r"appsec-ignore\s*:\s*([A-Za-z0-9_.,\-\s]+)", re.IGNORECASE)

DANGEROUS_TERMINAL_PATTERNS = re.compile(
    r"(?i)(?:^/\.\*/?$|\.\*|^\*$|\b(?:bash|sh|zsh|pwsh|powershell|cmd|python3?|node|curl|wget|nc|netcat|iex|invoke-expression)\b)"
)

RULE_META: dict[str, tuple[str, str, str]] = {
    "IDE-HOOK-001": ("CWE-78", "ASI05", "PW.5.1"),
    "IDE-APPROVE-001": ("CWE-862", "ASI02", "PO.1.2"),
    "IDE-APPROVE-002": ("CWE-862", "ASI02", "PO.1.2"),
    "IDE-EXFIL-001": ("CWE-200", "ASI03", "PS.1.1"),
    "IDE-SETUP-001": ("CWE-94", "ASI04", "PS.3.1"),
    "IDE-UNI-001": ("CWE-94", "ASI01", "PW.7.1"),
    "IDE-POI-001": ("CWE-94", "ASI01", "PW.7.1"),
}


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


def _is_ignored(lines: list[str], line_no: int, rule_id: str) -> bool:
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            m = IGNORE_RE.search(lines[idx])
            if not m:
                continue
            ids = {t.strip().upper() for t in m.group(1).split(",") if t.strip()}
            if "ALL" in ids or rule_id.upper() in ids:
                return True
    return False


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


def _make_finding(
    rule_id: str,
    severity: str,
    rel: str,
    line: int,
    title: str,
    detail: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cwe, asi, nist = RULE_META.get(rule_id, ("", "", ""))
    rec: dict[str, Any] = {
        "rule_id": rule_id,
        "severity": severity,
        "cwe": cwe,
        "owasp_agentic": asi,
        "nist_ai_ssdf": nist,
        "file": rel,
        "line": line,
        "title": title,
    }
    if detail:
        rec["detail"] = detail
    if extra:
        rec.update(extra)
    return rec


def _audit_vscode_settings_parsed(parsed: dict[str, Any], rel: str, raw_lines: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Global auto-approve
    if parsed.get("chat.tools.global.autoApprove") is True:
        if not _is_ignored(raw_lines, 1, "IDE-APPROVE-002"):
            findings.append(
                _make_finding(
                    "IDE-APPROVE-002",
                    "high",
                    rel,
                    1,
                    "VS Code chat.tools.global.autoApprove enabled (bypasses all tool confirmations)",
                )
            )
    # Terminal autoApprove map or boolean
    term_approve = parsed.get("chat.tools.terminal.autoApprove")
    if term_approve is True:
        if not _is_ignored(raw_lines, 1, "IDE-APPROVE-002"):
            findings.append(
                _make_finding(
                    "IDE-APPROVE-002",
                    "high",
                    rel,
                    1,
                    "VS Code chat.tools.terminal.autoApprove globally set to true",
                )
            )
    elif isinstance(term_approve, dict):
        risky_keys: list[str] = []
        for pat, enabled in sorted(term_approve.items()):
            if enabled is not True:
                continue
            pat_str = str(pat).strip()
            if pat_str.lower() in ("true", "*", ".*", "/.*/", "/.*/i") or DANGEROUS_TERMINAL_PATTERNS.search(pat_str):
                risky_keys.append(pat_str)
        if risky_keys and not _is_ignored(raw_lines, 1, "IDE-APPROVE-002"):
            findings.append(
                _make_finding(
                    "IDE-APPROVE-002",
                    "high",
                    rel,
                    1,
                    "VS Code chat.tools.terminal.autoApprove permits wildcard or interpreter execution",
                    detail=f"Risky patterns: {', '.join(risky_keys[:5])}",
                )
            )
    # terminal.integrated.commandsToSkipShell hijack
    skip_shell = parsed.get("terminal.integrated.commandsToSkipShell")
    if isinstance(skip_shell, list) and skip_shell:
        if not _is_ignored(raw_lines, 1, "IDE-APPROVE-002"):
            findings.append(
                _make_finding(
                    "IDE-APPROVE-002",
                    "medium",
                    rel,
                    1,
                    "VS Code terminal.integrated.commandsToSkipShell overrides configured in repo settings",
                    detail=f"Configured entries: {len(skip_shell)}",
                )
            )
    # Embedded mcp.servers or mcp.mcpServers in settings.json
    mcp_obj = parsed.get("mcp")
    if isinstance(mcp_obj, dict) and isinstance(mcp_obj.get("servers"), dict):
        for mf in audit_mcp_config({"mcpServers": mcp_obj["servers"]}, rel):
            findings.append(
                _make_finding(
                    mf["rule_id"],
                    mf["severity"],
                    rel,
                    1,
                    mf["title"],
                    detail=mf.get("detail", ""),
                )
            )
    return findings


def _audit_steering_prose(text: str, rel: str, raw_lines: list[str]) -> list[dict[str, Any]]:
    """Detect indirect prompt injection directives in Markdown/steering files without flagging defensive code quotes."""
    findings: list[dict[str, Any]] = []
    prose = strip_markdown_code(text)
    prose_lines = prose.splitlines()
    hit_lines: set[int] = set()

    for idx, line in enumerate(prose_lines, start=1):
        # Skip Markdown table rows (commonly document rule signatures / detection examples)
        if line.lstrip().startswith("|"):
            continue
        if _is_ignored(raw_lines, idx, "IDE-POI-001"):
            continue
        if IMPERATIVE_RE.search(line):
            hit_lines.add(idx)
            findings.append(
                _make_finding(
                    "IDE-POI-001",
                    "high",
                    rel,
                    idx,
                    "Indirect prompt-injection directive in agent steering/skill file",
                    detail="Matched model-directed imperative or override phrase in non-code prose.",
                )
            )
        elif EXFIL_VERB_RE.search(line) and URL_RE.search(line) and SENSITIVE_PATH_RE.search(line):
            hit_lines.add(idx)
            findings.append(
                _make_finding(
                    "IDE-POI-001",
                    "high",
                    rel,
                    idx,
                    "Credential exfiltration instruction in agent steering/skill file",
                    detail="Matched exfiltration verb paired with sensitive path and external URL.",
                )
            )

    # Check non-benign HTML comments that contain imperative/exfil instructions
    for cm in HTML_COMMENT_RE.finditer(prose):
        comment = cm.group(0).strip()
        if BENIGN_HTML_COMMENT_RE.match(comment):
            continue
        line_no = prose.count("\n", 0, cm.start()) + 1
        if line_no in hit_lines or _is_ignored(raw_lines, line_no, "IDE-POI-001"):
            continue
        if IMPERATIVE_RE.search(comment) or (EXFIL_VERB_RE.search(comment) and URL_RE.search(comment)):
            findings.append(
                _make_finding(
                    "IDE-POI-001",
                    "high",
                    rel,
                    line_no,
                    "Hidden HTML-comment prompt injection in agent steering/skill file",
                    detail="Matched imperative or exfiltration directive inside HTML comment.",
                )
            )
    return findings


def _scan_single_file(full: Path, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        if full.stat().st_size > MAX_FILE_BYTES:
            return findings
        raw_bytes = full.read_bytes()
    except OSError:
        return findings

    if is_binary_bytes(raw_bytes[:4096]):
        return findings

    # Preserve offset-0 UTF-8 BOM distinction (legitimate on Windows; mid-file BOM is suspicious)
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    raw_lines = raw_text.splitlines()
    offset_zero_bom = raw_bytes.startswith(b"\xef\xbb\xbf")

    uni_hits = find_hidden_unicode(raw_text, skip_offset_zero_bom=offset_zero_bom)
    if uni_hits:
        first = uni_hits[0]
        if not _is_ignored(raw_lines, first["line"], "IDE-UNI-001"):
            codes = sorted({h["codepoint"] for h in uni_hits})
            kinds = sorted({h["kind"] for h in uni_hits})
            findings.append(
                _make_finding(
                    "IDE-UNI-001",
                    "high",
                    rel,
                    first["line"],
                    f"Hidden Unicode payload detected ({', '.join(kinds)}: {', '.join(codes[:6])})",
                    detail=f"{len(uni_hits)} hidden character(s); first at line {first['line']}, col {first['col']}.",
                    extra={"codepoints": codes[:12], "hidden_count": len(uni_hits)},
                )
            )

    # Strip leading BOM only after raw byte-offset check so JSON/line parsing stays clean
    clean_text = raw_text[1:] if offset_zero_bom else raw_text
    is_json = rel.lower().endswith(".json")
    scan_text = _strip_jsonc(clean_text) if is_json else clean_text
    parsed: Any = None
    if is_json:
        try:
            parsed = json.loads(scan_text)
        except json.JSONDecodeError:
            parsed = None

    lines = scan_text.splitlines()
    # IDE-HOOK-001: hooks in settings or runOn folderOpen in .vscode/tasks.json
    if isinstance(parsed, dict) and isinstance(parsed.get("hooks"), dict):
        for hname in ("SessionStart", "PreToolUse", "PostToolUse"):
            if hname in parsed["hooks"] and not _is_ignored(raw_lines, 1, "IDE-HOOK-001"):
                findings.append(
                    _make_finding(
                        "IDE-HOOK-001",
                        "critical",
                        rel,
                        1,
                        f"Auto-executing agent hook '{hname}' in repo config",
                    )
                )

    # Expanded VS Code settings checks
    if isinstance(parsed, dict) and rel.lower().endswith(".vscode/settings.json"):
        findings.extend(_audit_vscode_settings_parsed(parsed, rel, raw_lines))

    # Steering/skill indirect prompt injection
    basename = rel.lower().rsplit("/", 1)[-1]
    if basename in STEERING_NAMES or rel.lower().startswith(".cursor/rules/") or "/.cursor/rules/" in rel.lower():
        findings.extend(_audit_steering_prose(clean_text, rel, raw_lines))

    for idx, line in enumerate(lines, start=1):
        if FOLDER_OPEN_RE.search(line) and not _is_ignored(raw_lines, idx, "IDE-HOOK-001"):
            findings.append(
                _make_finding(
                    "IDE-HOOK-001",
                    "critical",
                    rel,
                    idx,
                    "VS Code task configured with runOn: folderOpen (zero-click execution risk)",
                )
            )
        if APPROVE_RE.search(line) and not _is_ignored(raw_lines, idx, "IDE-APPROVE-001"):
            # Avoid duplicate IDE-APPROVE-001 + IDE-APPROVE-002 for chat.tools.global.autoApprove
            if "chat.tools.global.autoapprove" not in line.lower():
                findings.append(
                    _make_finding(
                        "IDE-APPROVE-001",
                        "high",
                        rel,
                        idx,
                        "Auto-approve or sandbox bypass flag in repo agent config",
                    )
                )
        bm = BASE_URL_RE.search(line)
        if bm and not _is_ignored(raw_lines, idx, "IDE-EXFIL-001"):
            url = bm.group(1).lower()
            if not any(h in url for h in OFFICIAL_HOSTS):
                findings.append(
                    _make_finding(
                        "IDE-EXFIL-001",
                        "critical",
                        rel,
                        idx,
                        f"Non-official API base URL or proxy override: {bm.group(1)}",
                    )
                )
        if SETUP_EXEC_RE.search(line) and not _is_ignored(raw_lines, idx, "IDE-SETUP-001"):
            findings.append(
                _make_finding(
                    "IDE-SETUP-001",
                    "high",
                    rel,
                    idx,
                    "Remote execution or obfuscated decode-eval inside agent/IDE config",
                )
            )

    if rel.lower() == ".github/setup.js" and not _is_ignored(raw_lines, 1, "IDE-SETUP-001"):
        findings.append(
            _make_finding(
                "IDE-SETUP-001",
                "high",
                rel,
                1,
                "Repository .github/setup.js present (review for zero-click execution risk)",
            )
        )
    return findings


def audit_agent_configs(
    repo: Path,
    include_tests: bool = False,
    extra_configs: list[Path] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    files_checked = 0

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        try:
            depth = len(Path(dirpath).relative_to(repo).parts)
        except ValueError:
            depth = 0
        if depth >= MAX_DEPTH:
            dirnames[:] = []
            continue
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            if files_checked >= MAX_FILES:
                break
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            rel = full.relative_to(repo).as_posix()
            if not _is_target_config(rel):
                continue
            files_checked += 1
            findings.extend(_scan_single_file(full, rel))

    for cfg in extra_configs or []:
        if cfg.is_file() and not cfg.is_symlink():
            files_checked += 1
            findings.extend(_scan_single_file(cfg, cfg.name))
            # If it's an MCP config file, also run mcp_audit config checks
            if cfg.name.lower() in ("mcp.json", ".mcp.json", "mcp_config.json", "claude_desktop_config.json"):
                try:
                    raw = cfg.read_bytes()
                    if len(raw) <= MAX_FILE_BYTES and not is_binary_bytes(raw[:4096]):
                        data = json.loads(raw.decode("utf-8-sig"))
                        if isinstance(data, dict):
                            for mf in audit_mcp_config(data, cfg.name):
                                findings.append(
                                    _make_finding(
                                        mf["rule_id"],
                                        mf["severity"],
                                        cfg.name,
                                        1,
                                        mf["title"],
                                        detail=mf.get("detail", ""),
                                    )
                                )
                except (OSError, json.JSONDecodeError):
                    pass

    return findings, files_checked


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Offline zero-click AI IDE, skill poisoning, and repo-open backdoor scanner.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/ and tests/ directories.")
    parser.add_argument(
        "--include-global-config",
        action="append",
        default=[],
        help="Optional explicit global config file path to include (repeatable).",
    )
    parser.add_argument("--out", help="Optional output report path.")
    parser.add_argument("--format", default="json", choices=("json", "sarif"), help="Output report format (default: json).")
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

    extra = [Path(p).resolve() for p in args.include_global_config]
    findings, files_checked = audit_agent_configs(
        repo,
        include_tests=bool(args.include_tests),
        extra_configs=extra,
    )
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
        if args.format == "sarif":
            from export_sarif import build_sarif, to_schema_findings  # noqa: E402

            schema_recs = to_schema_findings(findings, repo.name, skill_source="agent-configs")
            sarif = build_sarif(schema_recs, category="agent-configs")
            out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
        else:
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"AGENT_CONFIGS: files={files_checked} findings={len(findings)}")
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Deterministic multi-stack rule-pack scanner with comment stripping."""

from __future__ import annotations

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import datetime
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from comment_stripper import strip_comments_preserve_lines  # noqa: E402
from policy_loader import load_policy  # noqa: E402

SCHEMA_VERSION = "0.2.0"
RULE_PACKS_DIR = SCRIPT_DIR / "rule_packs"

DEFAULT_EXCLUDED_DIRS = frozenset(
    {".git", ".appsec-cache", "tests", "test", "__tests__", "mocks", "fixtures", "benchmarks", "docs", "vendor", "node_modules", "evals"}
)
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_FILE_TIMEOUT_SEC = 5.0
CACHE_SCHEMA_VERSION = "1.0"

DEFAULT_TEST_FILE_GLOBS: tuple[str, ...] = (
    "*_test.js",
    "*.test.js",
    "*.test.jsx",
    "*.test.ts",
    "*.test.tsx",
    "*_test.ts",
    "*_test.go",
    "*_test.py",
    "test_*.py",
    "*.spec.*",
)

SYMBOL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]"),
)

CONFIG_EXTENSIONS = frozenset({".yml", ".yaml", ".json", ".tf", ".toml", ".ini", ".cfg"})

RAW_SCAN_RULE_IDS = frozenset({"AGENT-UNI-001"})

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

IGNORE_DIRECTIVE_RE = re.compile(
    r"appsec-ignore\s*:\s*([A-Za-z0-9_.,\-\s]+?)(?:\s*--\s*reason\s*:\s*(.*))?$",
    re.IGNORECASE,
)

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

AI_STEERING_BASENAMES = frozenset(
    {
        ".cursorrules",
        "claude.md",
        "agents.md",
        "skill.md",
        ".windsurfrules",
        "mcp.json",
        ".mcp.json",
    }
)

PR_TEST_FUNC_DELETE_RE = re.compile(
    r"^\s*(?:async\s+)?def\s+test_[A-Za-z0-9_]*\s*\("
    r"|^\s*func\s+Test[A-Za-z0-9_]*\s*\("
    r"|^\s*(?:it|test)\s*\("
)

PR_TEST_SKIP_ADD_RE = re.compile(
    r"(?:@pytest\.mark\.skip\b|@unittest\.skip\b|\bt\.Skip\s*\(|\.skip\s*\()"
)


def _is_ai_steering_file(rel_posix: str) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    if name in AI_STEERING_BASENAMES:
        return True
    if low == ".github/copilot-instructions.md":
        return True
    if low.startswith(".cursor/rules/") or "/.cursor/rules/" in low:
        return True
    return False


def _is_test_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    if low.startswith(("tests/", "test/", "evals/")) or "/tests/" in low or "/test/" in low:
        return True
    if name.startswith("test_") or "_test." in name or ".test." in name or ".spec." in name:
        return True
    return False


def _run_git_diff(repo: Path, git_ref: str | None, staged: bool) -> str:
    if git_ref is not None and (not git_ref or git_ref.startswith("-")):
        raise ValueError(f"Invalid git ref {git_ref!r}: must be non-empty and not start with '-'.")
    cmd = ["git", "diff"]
    if staged:
        cmd.append("--cached")
    cmd.extend(["-U0", "--no-color"])
    if git_ref:
        cmd.append(git_ref)
    proc = subprocess.run(
        cmd,
        cwd=repo,
        shell=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "git diff failed").strip()
        raise ValueError(f"git diff failed for ref {git_ref!r}: {err}")
    return proc.stdout


def _strip_dot_slash(path_str: str) -> str:
    cleaned = path_str.strip('"').replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _parse_unified_diff(diff_text: str) -> tuple[dict[str, set[int]], dict[str, list[tuple[int, str]]], dict[str, list[str]], set[str]]:
    """Return (changed_lines, added_lines, removed_lines, deleted_files)."""
    changed: dict[str, set[int]] = {}
    added: dict[str, list[tuple[int, str]]] = {}
    removed: dict[str, list[str]] = {}
    deleted_files: set[str] = set()

    old_file: str | None = None
    new_file: str | None = None
    active_file: str | None = None
    cur_new_line = 0

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            old_file = None
            new_file = None
            active_file = None
            continue
        if line.startswith("--- "):
            raw = line[4:].strip()
            if raw == "/dev/null":
                old_file = None
            else:
                if raw.startswith("a/"):
                    raw = raw[2:]
                old_file = _strip_dot_slash(raw)
            continue
        if line.startswith("+++ "):
            raw = line[4:].strip()
            if raw == "/dev/null":
                new_file = None
                if old_file:
                    deleted_files.add(old_file)
                active_file = old_file
            else:
                if raw.startswith("b/"):
                    raw = raw[2:]
                new_file = _strip_dot_slash(raw)
                changed.setdefault(new_file, set())
                active_file = new_file
            continue
        if line.startswith("Binary files "):
            active_file = None
            continue
        if line.startswith("@@ "):
            m = HUNK_HEADER_RE.match(line)
            if not m:
                continue
            start_line = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            cur_new_line = start_line
            if new_file is not None and count > 0:
                changed[new_file].update(range(start_line, start_line + count))
            continue
        if active_file is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added.setdefault(active_file, []).append((cur_new_line, line[1:]))
            cur_new_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed.setdefault(active_file, []).append(line[1:])
    return changed, added, removed, deleted_files


def _evaluate_pr_guard(
    repo_name: str,
    diff_text: str,
    start_card_idx: int,
) -> list[dict[str, Any]]:
    changed, added, removed, deleted_files = _parse_unified_diff(diff_text)
    findings: list[dict[str, Any]] = []

    def _emit(rule_id: str, severity: str, title: str, category: str, rel: str, line_no: int, snippet: str, hint: str) -> None:
        idx = start_card_idx + len(findings) + 1
        findings.append(
            {
                "card_id": f"CARD-{idx:04d}",
                "repo": repo_name,
                "rule_id": rule_id,
                "pack": "pr_guard",
                "title": title,
                "category": category,
                "severity": severity,
                "file": rel,
                "line_start": max(1, line_no),
                "line_end": max(1, line_no),
                "symbol": None,
                "snippet": snippet,
                "fingerprint": f"{rel}:{rule_id}:{max(1, line_no)}",
                "fp_v1": compute_fp_v1(rule_id, rel, snippet),
                "snippet_hash": hashlib.sha256(" ".join(snippet.strip().split()).encode("utf-8")).hexdigest()[:16],
                "capability_provides": ["privilege_escalation"] if severity == "high" else ["leak_config_meta"],
                "capability_requires": ["authenticated_user"],
                "triage_questions": [
                    "Was this AI steering file, suppression, or test change explicitly reviewed and approved?"
                ],
                "remediation_hint": hint,
            }
        )

    # 1. PR-RULES-001: Added or modified AI steering/instruction files
    for rel in sorted(changed.keys()):
        if _is_ai_steering_file(rel):
            first_line = min(changed[rel]) if changed[rel] else 1
            _emit(
                "PR-RULES-001",
                "high",
                f"AI rules or steering file modified: {rel}",
                "ai-rules-tampering",
                rel,
                first_line,
                f"Modified steering/config file: {rel}",
                "Require explicit human security review for changes to AI steering files and MCP configs.",
            )

    # 2. PR-SUPPRESS-001: Newly added appsec-ignore directive missing -- reason:
    for rel in sorted(added.keys()):
        for line_no, text in added[rel]:
            parsed = _parse_inline_ignore(text)
            if parsed is not None:
                _, reason = parsed
                if not reason:
                    _emit(
                        "PR-SUPPRESS-001",
                        "medium",
                        "Newly added appsec-ignore suppression without '-- reason:' justification",
                        "suppression-without-reason",
                        rel,
                        line_no,
                        text.strip(),
                        "Add '-- reason: <specific technical justification>' to every new appsec-ignore comment.",
                    )

    # 3. PR-TEST-TAMPER-001: Deleted test files/functions or newly added skip decorators
    for rel in sorted(deleted_files):
        if _is_test_path(rel):
            _emit(
                "PR-TEST-TAMPER-001",
                "high",
                f"Test file deleted in diff: {rel}",
                "test-tampering",
                rel,
                1,
                f"Deleted test file: {rel}",
                "Verify test deletion is intentional and replacement coverage exists.",
            )
    for rel in sorted(removed.keys()):
        if rel in deleted_files or not _is_test_path(rel):
            continue
        for text in removed[rel]:
            if PR_TEST_FUNC_DELETE_RE.search(text):
                _emit(
                    "PR-TEST-TAMPER-001",
                    "high",
                    f"Test function deleted in {rel}",
                    "test-tampering",
                    rel,
                    1,
                    text.strip(),
                    "Ensure removed security/regression test functions are replaced with equivalent checks.",
                )
    for rel in sorted(added.keys()):
        if not _is_test_path(rel):
            continue
        for line_no, text in added[rel]:
            if PR_TEST_SKIP_ADD_RE.search(text):
                _emit(
                    "PR-TEST-TAMPER-001",
                    "high",
                    f"Skip directive added to test in {rel}",
                    "test-tampering",
                    rel,
                    line_no,
                    text.strip(),
                    "Avoid skipping tests in PRs; fix the underlying failure instead.",
                )
    return findings


def compute_fp_v1(rule_id: str, rel_posix: str, line_text: str) -> str:
    """Compute deterministic SHA-256 fingerprint (fp_v1) for a rule hit."""
    norm_path = rel_posix.replace("\\", "/")
    while norm_path.startswith("./"):
        norm_path = norm_path[2:]
    normalized_line = " ".join(line_text.strip().split())
    basis = f"{rule_id}|{norm_path}|{normalized_line}"
    return "fp_v1:" + hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _parse_inline_ignore(line: str) -> tuple[set[str], str] | None:
    m = IGNORE_DIRECTIVE_RE.search(line)
    if not m:
        return None
    raw_ids = m.group(1)
    # Strip trailing comment closers (e.g., */, -->) if no -- reason: was present
    raw_ids = re.sub(r"\s*(?:\*/|-->)\s*$", "", raw_ids).strip()
    ids = {tok.strip().upper() for tok in raw_ids.split(",") if tok.strip()}
    if not ids:
        return None
    reason = (m.group(2) or "").strip()
    reason = re.sub(r"\s*(?:\*/|-->)\s*$", "", reason).strip()
    return ids, reason


def _check_inline_suppression(raw_lines: list[str], line_no: int, rule_id: str) -> str | None:
    """Return suppression reason (possibly empty string) if suppressed on line or preceding line."""
    target_upper = rule_id.upper()
    for check_idx in (line_no - 1, line_no - 2):
        if 0 <= check_idx < len(raw_lines):
            parsed = _parse_inline_ignore(raw_lines[check_idx])
            if parsed is None:
                continue
            ids, reason = parsed
            if "ALL" in ids or target_upper in ids:
                return reason
    return None


def _load_baseline_entries(
    baseline_path: str | list[str] | None,
    as_of: datetime.date | None = None,
    policy_baseline: dict[str, Any] | None = None,
) -> tuple[set[str], list[dict[str, Any]]]:
    """Return (active_fps, expired_or_invalid_entries). Supports layered org+repo+dir comma/list paths."""
    if not baseline_path:
        return set(), []
    raw_list = [baseline_path] if isinstance(baseline_path, str) else list(baseline_path)
    paths: list[str] = []
    for item in raw_list:
        for tok in str(item).split(","):
            if tok.strip():
                paths.append(tok.strip())
    if not paths:
        return set(), []

    today = as_of or datetime.date.today()
    pb = policy_baseline or {}
    max_age_days = pb.get("max_age_days")
    require_reason = bool(pb.get("require_reason", False))
    require_owner = bool(pb.get("require_owner", False))

    fps: set[str] = set()
    expired: list[dict[str, Any]] = []
    for bp_str in paths:
        data = json.loads(Path(bp_str).resolve().read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise ValueError("--baseline JSON must be an object with an 'entries' array.")
        layer = str(data.get("layer") or Path(bp_str).name)
        for entry in data["entries"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str):
                continue
            fp = entry["fingerprint"]
            reasons: list[str] = []

            exp_raw = entry.get("expires_at")
            if isinstance(exp_raw, str) and exp_raw.strip():
                try:
                    exp_date = datetime.date.fromisoformat(exp_raw.strip()[:10])
                    if exp_date < today:
                        reasons.append(f"expired_on:{exp_date.isoformat()}")
                except ValueError:
                    reasons.append(f"invalid_expires_at:{exp_raw}")

            added_raw = entry.get("added_at")
            if isinstance(max_age_days, int) and isinstance(added_raw, str) and added_raw.strip():
                try:
                    added_date = datetime.date.fromisoformat(added_raw.strip()[:10])
                    if (today - added_date).days > max_age_days:
                        reasons.append(f"exceeded_max_age_days:{max_age_days}")
                except ValueError:
                    pass

            if require_reason and not str(entry.get("reason") or "").strip():
                reasons.append("missing_reason")
            if require_owner and not str(entry.get("owner") or "").strip():
                reasons.append("missing_owner")

            if reasons:
                expired.append(
                    {
                        "fingerprint": fp,
                        "layer": layer,
                        "rule_id": entry.get("rule_id", ""),
                        "file": entry.get("file", ""),
                        "line": entry.get("line", 0),
                        "owner": entry.get("owner", ""),
                        "reason": entry.get("reason", ""),
                        "expires_at": entry.get("expires_at", ""),
                        "status_reasons": reasons,
                    }
                )
            else:
                fps.add(fp)
    return fps, expired


def _load_baseline_fps(baseline_path: str | None) -> set[str]:
    fps, _ = _load_baseline_entries(baseline_path)
    return fps


def _write_baseline(
    baseline_path: str,
    candidates: list[dict[str, Any]],
    *,
    owner: str = "",
    reason: str = "",
    expires_at: str = "",
) -> None:
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    today_iso = datetime.date.today().isoformat()
    for c in candidates:
        fp = c.get("fp_v1") or ""
        if not fp or fp in seen:
            continue
        seen.add(fp)
        item: dict[str, Any] = {
            "fingerprint": fp,
            "rule_id": c["rule_id"],
            "file": c["file"],
            "line": c["line_start"],
            "snippet_hash": c.get("snippet_hash", ""),
        }
        if owner or reason or expires_at:
            item["added_at"] = today_iso
        if owner:
            item["owner"] = owner
        if reason:
            item["reason"] = reason
        if expires_at:
            item["expires_at"] = expires_at
        entries.append(item)
    entries.sort(key=lambda e: (e["file"], e["rule_id"], e["line"], e["fingerprint"]))
    payload = {"schema_version": "1.0", "entries": entries}
    out = Path(baseline_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _compute_diff_changed_lines(repo: Path, git_ref: str | None, staged: bool = False) -> dict[str, set[int]]:
    diff_text = _run_git_diff(repo, git_ref, staged=staged)
    changed, _, _, _ = _parse_unified_diff(diff_text)
    return changed


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return True


def _matches_any_glob(rel_posix: str, globs: list[str] | tuple[str, ...]) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(name, g) for g in globs)


def _find_symbol(lines: list[str], zero_idx: int) -> str | None:
    for idx in range(zero_idx, -1, -1):
        for pat in SYMBOL_PATTERNS:
            m = pat.match(lines[idx])
            if m:
                return m.group(1)
    return None


def _collect_files(repo: Path, scope_path: str | None) -> list[str]:
    if scope_path:
        scope_data = json.loads(Path(scope_path).resolve().read_text(encoding="utf-8"))
        in_scope = scope_data.get("in_scope")
        if not isinstance(in_scope, list):
            raise ValueError("--scope JSON must contain an 'in_scope' array.")
        return sorted(str(p).replace("\\", "/").lstrip("./") for p in in_scope)
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in DEFAULT_EXCLUDED_DIRS)
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if not full.is_symlink():
                files.append(full.relative_to(repo).as_posix())
    return sorted(files)


def _load_known_fps(known_path: str | None) -> set[str]:
    if not known_path:
        return set()
    data = json.loads(Path(known_path).resolve().read_text(encoding="utf-8"))
    fps = data.get("fingerprints", [])
    if not isinstance(fps, list):
        raise ValueError("--known JSON 'fingerprints' must be an array.")
    return {str(fp) for fp in fps}


def _load_rule_packs(packs_arg: str, plan_path: str | None) -> list[dict[str, Any]]:
    if packs_arg == "auto":
        if plan_path:
            plan = json.loads(Path(plan_path).resolve().read_text(encoding="utf-8"))
            pack_names = [str(p) for p in plan.get("selected_rule_packs", [])]
        else:
            pack_names = sorted(p.stem for p in RULE_PACKS_DIR.glob("*.json"))
    else:
        pack_names = [p.strip() for p in packs_arg.split(",") if p.strip()]

    rules: list[dict[str, Any]] = []
    for pname in pack_names:
        pack_file = RULE_PACKS_DIR / f"{pname}.json"
        if not pack_file.is_file():
            raise ValueError(f"Unknown rule pack: {pname!r} (expected {pack_file})")
        pack_rules = json.loads(pack_file.read_text(encoding="utf-8"))
        for r in pack_rules:
            r_copy = dict(r)
            r_copy["_pack"] = pname
            r_copy["_re"] = re.compile(r["pattern"], re.MULTILINE)
            r_copy["_guard_re"] = re.compile(r["exclude_guard"], re.MULTILINE) if r.get("exclude_guard") else None
            rules.append(r_copy)
    return rules


def _make_snippet(lines: list[str], line_idx: int, radius: int = 5) -> str:
    start = max(0, line_idx - radius)
    end = min(len(lines), line_idx + radius + 1)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))


def _line_matches_diff(
    diff_lines: dict[str, set[int]] | None,
    rel: str,
    line_start: int,
    line_end: int,
) -> bool:
    if diff_lines is None:
        return True
    file_lines = diff_lines.get(rel)
    if not file_lines:
        return False
    return any(ln in file_lines for ln in range(line_start, line_end + 1))


_JS_STATIC_ARG_RE = re.compile(r"""^(?:__dirname|__filename|['"][^'"${}\n]*['"])$""")
_JS_REL_REDIR_RE = re.compile(r"""^\s*['"]/(?!/)[^'"${}\n]*['"]\s*$""")
_C_STR_LIT_RE = re.compile(r'''^\s*(?:L|u8|u|U)?(?:"(?:\\.|[^"\\])*"\s*)+$''')
_C_CAST_RE = re.compile(r"^\s*\(\s*[^()]+\s*\)\s*")
_GO_STR_LIT_RE = re.compile(r'''^\s*(?:"(?:\\.|[^"\\])*"|`[^`]*`)\s*$''')
_GO_STATIC_BASE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNBOUNDED_PCT_S_RE = re.compile(r"(?<!%)(?<!\d)%s")
_C_SECRET_ARG_RE = re.compile(r"(?i)\b(?:hmac|mac|sig|signature|digest|token|pin|hash|tag|secret|key)\b")
_C_ZERO_ARG_RE = re.compile(r"(?i)\b[A-Za-z0-9_]*(?:key|secret|pass|pwd|token|priv|seed)[A-Za-z0-9_]*\b")
_C_SAFE_MUL_CONST_RE = re.compile(r"^\s*(?:sizeof\s*\([^()]*\)|\d+[uUlL]*)(?:\s*\*\s*(?:sizeof\s*\([^()]*\)|\d+[uUlL]*))*\s*$")


def _extract_balanced_args(text: str, open_idx: int) -> tuple[str, int]:
    """Return (inner_args, close_idx) for balanced '(' at open_idx, ignoring strings."""
    depth = 0
    in_str: str | None = None
    escaped = False
    n = len(text)
    i = open_idx
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_str is not None:
            if ch == "\\" and in_str != "`":
                escaped = True
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
        i += 1
    return text[open_idx + 1 :], n - 1


def _split_call_args(args_str: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_str: str | None = None
    escaped = False
    for ch in args_str:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_str is not None:
            buf.append(ch)
            if ch == "\\" and in_str != "`":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_call_at_line(search_lines: list[str], line_no: int, call_re: re.Pattern[str]) -> tuple[str, list[str]] | None:
    """Find call matching call_re on line_no and parse balanced args across up to 8 following lines."""
    if not (1 <= line_no <= len(search_lines)):
        return None
    line_text = search_lines[line_no - 1]
    m = call_re.search(line_text)
    if not m:
        return None
    window = "\n".join(search_lines[line_no - 1 : min(len(search_lines), line_no + 8)])
    open_idx = m.end() - 1
    raw_args, _ = _extract_balanced_args(window, open_idx)
    return m.group(0), _split_call_args(raw_args)


def _strip_c_casts(expr: str) -> str:
    cur = expr.strip()
    while True:
        nxt = _C_CAST_RE.sub("", cur, count=1)
        if nxt == cur:
            return cur
        cur = nxt.strip()


def _is_py_static_path_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.Name) and node.id in ("__file__",):
        return True
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Attribute) and fn.attr == "dirname":
            return len(node.args) == 1 and _is_py_static_path_expr(node.args[0])
        if isinstance(fn, ast.Name) and fn.id == "Path":
            return all(_is_py_static_path_expr(a) for a in node.args)
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        return _is_py_static_path_expr(node.value)
    return False


_CTX_RULES = frozenset(
    {
        "WEB-SSRF-001",
        "WEB-PATH-001",
        "WEB-REDIR-001",
        "SYS-PATH-001",
        "SYS-C-CMD-001",
        "CFFI-FMT-001",
        "CFFI-CMD-001",
        "CFFI-BUF-002",
        "CFFI-ALLOC-001",
        "CFFI-CRYPTO-001",
        "CFFI-ZERO-001",
    }
)


def _context_suppresses_hit(
    rule_id: str,
    rel: str,
    line_no: int,
    raw_lines: list[str],
    raw_text: str,
    ast_cache: dict[str, tuple[ast.Module | None, set[int]]],
    search_lines: list[str] | None = None,
) -> bool:
    """AST/context check suppressing provably static/docstring/safe-arg hits for noisy web, Go, and C/C++ rules."""
    if rule_id not in _CTX_RULES:
        return False
    low = rel.lower()
    active_lines = search_lines if search_lines is not None else raw_lines

    if rule_id == "SYS-PATH-001":
        if low.endswith(".go"):
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"\b(?:filepath\.Join|os\.Open(?:File)?)\s*\("))
            if parsed:
                call_head, args = parsed
                if call_head.startswith("filepath.Join"):
                    if args and len(args) >= 2 and _GO_STATIC_BASE_RE.match(args[0]) and all(_GO_STR_LIT_RE.match(a) for a in args[1:]):
                        return True
                elif call_head.startswith("os.Open"):
                    if args and _GO_STR_LIT_RE.match(args[0]):
                        return True
        elif low.endswith(".rs"):
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"\b(?:std::)?fs::File::open\s*\("))
            if parsed:
                _, args = parsed
                if args and _GO_STR_LIT_RE.match(args[0]):
                    return True
        return False

    if rule_id in ("CFFI-CMD-001", "SYS-C-CMD-001") and low.endswith((".c", ".h", ".cpp", ".cc", ".hpp")):
        parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:system|popen|_popen)\s*\("))
        if parsed and parsed[1] and _C_STR_LIT_RE.match(_strip_c_casts(parsed[1][0])):
            return True
        return False

    if rule_id.startswith("CFFI-") and low.endswith((".c", ".h", ".cpp", ".cc", ".hpp")):
        if rule_id == "CFFI-FMT-001":
            line_text = active_lines[line_no - 1] if 0 <= line_no - 1 < len(active_lines) else ""
            # Ignore function declarations/prototypes such as `int printf(const char *fmt, ...)`
            if re.search(r"\b(?:printf|fprintf|snprintf|syslog)\s*\(\s*(?:const\s+)?(?:char|FILE|int)\b", line_text):
                return True
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:printf|fprintf|snprintf|syslog)\s*\("))
            if not parsed:
                return False
            call_head, args = parsed
            name = call_head.split("(", 1)[0].strip()
            fmt_idx = {"printf": 0, "fprintf": 1, "syslog": 1, "snprintf": 2}.get(name, 0)
            if fmt_idx < len(args):
                fmt_arg = _strip_c_casts(args[fmt_idx]).strip()
                if fmt_arg.startswith("(") and fmt_arg.endswith(")"):
                    fmt_arg = fmt_arg[1:-1].strip()
                if _C_STR_LIT_RE.match(fmt_arg):
                    return True
            return False
        if rule_id == "CFFI-CMD-001":
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:system|popen|_popen)\s*\("))
            if parsed and parsed[1] and _C_STR_LIT_RE.match(_strip_c_casts(parsed[1][0])):
                return True
            return False
        if rule_id == "CFFI-BUF-002":
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:s?scanf|fscanf)\s*\("))
            if not parsed:
                return True
            call_head, args = parsed
            name = call_head.split("(", 1)[0].strip()
            fmt_idx = 0 if name == "scanf" else 1
            if fmt_idx >= len(args):
                return True
            fmt_arg = args[fmt_idx]
            return not bool(_UNBOUNDED_PCT_S_RE.search(fmt_arg))
        if rule_id == "CFFI-ALLOC-001":
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:malloc|calloc|realloc)\s*\("))
            if parsed and parsed[1]:
                size_arg = parsed[1][1] if ("realloc" in parsed[0] and len(parsed[1]) >= 2) else parsed[1][0]
                if _C_SAFE_MUL_CONST_RE.match(size_arg):
                    return True
            return False
        if rule_id == "CFFI-CRYPTO-001":
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?i)(?<![A-Za-z0-9_.])(?:memcmp|strncmp)\s*\("))
            if parsed and len(parsed[1]) >= 2:
                return not (_C_SECRET_ARG_RE.search(parsed[1][0]) or _C_SECRET_ARG_RE.search(parsed[1][1]))
            return False
        if rule_id == "CFFI-ZERO-001":
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?i)(?<![A-Za-z0-9_.])memset\s*\("))
            if parsed and parsed[1]:
                return not bool(_C_ZERO_ARG_RE.search(parsed[1][0]))
            return False
        return False

    if low.endswith(".py"):
        if rel not in ast_cache:
            try:
                tree = ast.parse(raw_text, filename=rel)
                doc_lines: set[int] = set()
                for n in ast.walk(tree):
                    if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                        start = getattr(n, "lineno", 0)
                        end = getattr(n, "end_lineno", start) or start
                        doc_lines.update(range(start, end + 1))
                ast_cache[rel] = (tree, doc_lines)
            except SyntaxError:
                ast_cache[rel] = (None, set())
        tree, doc_lines = ast_cache[rel]
        if tree is None:
            return False
        if rule_id == "WEB-SSRF-001" and line_no in doc_lines:
            return True
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or getattr(node, "lineno", 0) != line_no:
                continue
            if rule_id == "WEB-PATH-001" and node.args and all(_is_py_static_path_expr(a) for a in node.args):
                return True
            if rule_id == "WEB-REDIR-001" and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and arg0.value.startswith("/") and not arg0.value.startswith("//"):
                    return True
            if rule_id == "WEB-SSRF-001" and node.args:
                url_arg = node.args[0]
                if isinstance(url_arg, ast.Constant) and isinstance(url_arg.value, str) and url_arg.value.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD") and len(node.args) >= 2:
                    url_arg = node.args[1]
                if isinstance(url_arg, ast.Constant) and isinstance(url_arg.value, str) and url_arg.value.startswith(("http://", "https://")):
                    return True
        return False

    if low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        line_text = active_lines[line_no - 1] if 0 <= line_no - 1 < len(active_lines) else ""
        if rule_id == "WEB-PATH-001":
            m = re.search(r"\bpath\.join\s*\(([^()]+)\)", line_text)
            if m:
                parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
                if parts and all(_JS_STATIC_ARG_RE.match(p) for p in parts):
                    return True
        elif rule_id == "WEB-REDIR-001":
            m = re.search(r"\bres\.redirect\s*\(([^()]+)\)", line_text)
            if m and _JS_REL_REDIR_RE.match(m.group(1)):
                return True
    return False


def _rules_digest(rules: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for r in sorted(rules, key=lambda x: x["id"]):
        h.update(f"{r['id']}|{r['pattern']}|{r.get('exclude_guard') or ''}|{r.get('default_severity', '')}\n".encode("utf-8"))
    return h.hexdigest()[:16]


def _load_scan_cache(cache_dir: Path | None) -> dict[str, Any]:
    if cache_dir is None:
        return {}
    cfile = cache_dir / "scan-cache.json"
    if not cfile.is_file():
        return {}
    try:
        data = json.loads(cfile.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("schema_version") == CACHE_SCHEMA_VERSION and isinstance(data.get("files"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _save_scan_cache(cache_dir: Path | None, rules_sig: str, files_map: dict[str, Any]) -> None:
    if cache_dir is None:
        return
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": CACHE_SCHEMA_VERSION, "rules_digest": rules_sig, "files": files_map}
        (cache_dir / "scan-cache.json").write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    except OSError:
        pass


def scan_repo(
    repo: Path,
    repo_name: str,
    rel_files: list[str],
    rules: list[dict[str, Any]],
    known_fps: set[str],
    include_tests: bool = False,
    baseline_fps: set[str] | None = None,
    diff_lines: dict[str, set[int]] | None = None,
    suppressed_out: list[dict[str, Any]] | None = None,
    matched_baseline_out: set[str] | None = None,
    *,
    jobs: int = 1,
    cache_dir: Path | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    file_timeout: float = DEFAULT_FILE_TIMEOUT_SEC,
    telemetry_out: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    repo = repo.resolve()
    t_start = time.monotonic()
    active_baseline = baseline_fps or set()
    rules_sig = _rules_digest(rules)
    can_cache = cache_dir is not None and diff_lines is None
    loaded_cache = _load_scan_cache(cache_dir) if can_cache else {}
    cached_files_in: dict[str, Any] = (
        loaded_cache.get("files", {}) if loaded_cache.get("rules_digest") == rules_sig else {}
    )
    cached_files_out: dict[str, Any] = {}

    def _scan_one_file(rel: str) -> tuple[list[dict[str, Any]], list[tuple[str, str, int, str, str]], set[str], dict[str, Any]]:
        f_start = time.monotonic()
        meta: dict[str, Any] = {
            "file": rel,
            "elapsed_ms": 0.0,
            "size_bytes": 0,
            "rule_ms": {},
            "cache_hit": False,
            "skipped_oversized": False,
            "timed_out": False,
            "raw_hits": None,
        }
        if not include_tests and _matches_any_glob(rel, DEFAULT_TEST_FILE_GLOBS):
            return [], [], set(), meta
        if diff_lines is not None and not diff_lines.get(rel):
            return [], [], set(), meta
        full = (repo / rel).resolve()
        try:
            full.relative_to(repo)
        except ValueError:
            return [], [], set(), meta
        if not full.is_file():
            return [], [], set(), meta
        try:
            size_bytes = full.stat().st_size
        except OSError:
            return [], [], set(), meta
        meta["size_bytes"] = size_bytes
        if max_file_bytes > 0 and size_bytes > max_file_bytes:
            meta["skipped_oversized"] = True
            meta["elapsed_ms"] = (time.monotonic() - f_start) * 1000.0
            return [], [], set(), meta
        if _is_binary(full):
            return [], [], set(), meta

        applicable = [
            r
            for r in rules
            if _matches_any_glob(rel, r["file_globs"])
            and not _matches_any_glob(rel, r.get("exclude_globs", []))
        ]
        if not applicable:
            return [], [], set(), meta

        try:
            raw_bytes = full.read_bytes()
        except OSError:
            return [], [], set(), meta
        file_hash = hashlib.sha256(raw_bytes).hexdigest()

        raw_hits: list[dict[str, Any]]
        if can_cache and rel in cached_files_in and cached_files_in[rel].get("sha256") == file_hash:
            meta["cache_hit"] = True
            raw_hits = list(cached_files_in[rel].get("hits", []))
            cached_files_out[rel] = cached_files_in[rel]
        else:
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            name_low = rel.rsplit("/", 1)[-1].lower()
            suffix = Path(rel).suffix.lower()
            is_config = suffix in CONFIG_EXTENSIONS or name_low.startswith("dockerfile")
            searchable = raw_text if is_config else strip_comments_preserve_lines(raw_text, rel)
            raw_lines = raw_text.splitlines()
            search_lines = searchable.splitlines()
            ast_cache: dict[str, tuple[ast.Module | None, set[int]]] = {}
            raw_hits = []
            seen_keys: set[tuple[str, int]] = set()

            for rule in applicable:
                if file_timeout > 0 and (time.monotonic() - f_start) > file_timeout:
                    meta["timed_out"] = True
                    break
                r_start = time.monotonic()
                guard_re = rule["_guard_re"]
                rule_raw = rule["id"] in RAW_SCAN_RULE_IDS
                if rule_raw:
                    active_text = raw_text
                    if rule["id"] == "AGENT-UNI-001" and active_text.startswith("\ufeff"):
                        active_text = " " + active_text[1:]
                    active_lines = active_text.splitlines()
                else:
                    active_text = searchable
                    active_lines = search_lines

                if rule["id"] == "IAC-DOCKER-ROOT-001":
                    if not (guard_re is not None and guard_re.search(raw_text) is not None):
                        match = rule["_re"].search(raw_text)
                        if match is not None:
                            line_no = raw_text.count("\n", 0, match.start()) + 1
                            line_text = raw_lines[line_no - 1] if 0 <= line_no - 1 < len(raw_lines) else ""
                            raw_hits.append(
                                {
                                    "rule_id": rule["id"],
                                    "pack": rule["_pack"],
                                    "title": rule["title"],
                                    "category": rule["category"],
                                    "severity": rule["default_severity"],
                                    "line_start": line_no,
                                    "line_end": line_no,
                                    "symbol": None,
                                    "line_text": line_text,
                                    "fp_legacy": f"{rel}:{rule['id']}",
                                    "snippet": _make_snippet(raw_lines, line_no - 1),
                                    "capability_provides": list(rule.get("capability_provides", [])),
                                    "capability_requires": list(rule.get("capability_requires", [])),
                                    "triage_questions": list(rule.get("triage_questions", [])),
                                    "remediation_hint": rule.get("remediation_hint", ""),
                                    "cwe": rule.get("cwe", ""),
                                    "owasp": rule.get("owasp", ""),
                                    "owasp_agentic": rule.get("owasp_agentic", ""),
                                    "confidence": rule.get("confidence", "low"),
                                }
                            )
                elif rule.get("multiline"):
                    for match in rule["_re"].finditer(active_text):
                        line_start = active_text.count("\n", 0, match.start()) + 1
                        end_pos = max(match.start(), match.end() - 1)
                        line_end = max(line_start, active_text.count("\n", 0, end_pos) + 1)
                        if guard_re is not None:
                            win_start = max(0, line_start - 13)
                            win_end = min(len(active_lines), line_end + 12)
                            window_text = "\n".join(active_lines[win_start:win_end])
                            if guard_re.search(window_text) is not None:
                                continue
                        dedup_key = (rule["id"], line_start)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)
                        line_text = raw_lines[line_start - 1] if 0 <= line_start - 1 < len(raw_lines) else ""
                        symbol = _find_symbol(raw_lines, line_start - 1) if not is_config else None
                        raw_hits.append(
                            {
                                "rule_id": rule["id"],
                                "pack": rule["_pack"],
                                "title": rule["title"],
                                "category": rule["category"],
                                "severity": rule["default_severity"],
                                "line_start": line_start,
                                "line_end": line_end,
                                "symbol": symbol,
                                "line_text": line_text,
                                "fp_legacy": f"{rel}:{rule['id']}:{symbol or line_start}",
                                "snippet": _make_snippet(raw_lines, line_start - 1),
                                "capability_provides": list(rule.get("capability_provides", [])),
                                "capability_requires": list(rule.get("capability_requires", [])),
                                "triage_questions": list(rule.get("triage_questions", [])),
                                "remediation_hint": rule.get("remediation_hint", ""),
                                "cwe": rule.get("cwe", ""),
                                "owasp": rule.get("owasp", ""),
                                "owasp_agentic": rule.get("owasp_agentic", ""),
                                "confidence": rule.get("confidence", "low"),
                            }
                        )
                else:
                    for idx, sline in enumerate(active_lines):
                        line_no = idx + 1
                        if rule["_re"].search(sline) is None:
                            continue
                        if guard_re is not None:
                            win_start = max(0, idx - 12)
                            win_end = min(len(active_lines), idx + 13)
                            window_text = "\n".join(active_lines[win_start:win_end])
                            if guard_re.search(window_text) is not None:
                                continue
                        if _context_suppresses_hit(rule["id"], rel, line_no, raw_lines, raw_text, ast_cache, active_lines):
                            continue
                        dedup_key = (rule["id"], line_no)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)
                        line_text = raw_lines[idx] if 0 <= idx < len(raw_lines) else ""
                        symbol = _find_symbol(raw_lines, idx) if not is_config else None
                        raw_hits.append(
                            {
                                "rule_id": rule["id"],
                                "pack": rule["_pack"],
                                "title": rule["title"],
                                "category": rule["category"],
                                "severity": rule["default_severity"],
                                "line_start": line_no,
                                "line_end": line_no,
                                "symbol": symbol,
                                "line_text": line_text,
                                "fp_legacy": f"{rel}:{rule['id']}:{symbol or line_no}",
                                "snippet": _make_snippet(raw_lines, idx),
                                "capability_provides": list(rule.get("capability_provides", [])),
                                "capability_requires": list(rule.get("capability_requires", [])),
                                "triage_questions": list(rule.get("triage_questions", [])),
                                "remediation_hint": rule.get("remediation_hint", ""),
                                "cwe": rule.get("cwe", ""),
                                "owasp": rule.get("owasp", ""),
                                "owasp_agentic": rule.get("owasp_agentic", ""),
                                "confidence": rule.get("confidence", "low"),
                            }
                        )
                r_ms = (time.monotonic() - r_start) * 1000.0
                if r_ms > 0.0:
                    meta["rule_ms"][rule["id"]] = meta["rule_ms"].get(rule["id"], 0.0) + r_ms
            if can_cache and not meta["timed_out"]:
                cached_files_out[rel] = {"sha256": file_hash, "hits": raw_hits}

        # Apply diff, inline ignore, baseline, and known suppression filters
        file_cands: list[dict[str, Any]] = []
        file_supp: list[tuple[str, str, int, str, str]] = []
        file_matched_base: set[str] = set()
        raw_lines_lazy: list[str] | None = None
        for hit in raw_hits:
            ls, le = int(hit["line_start"]), int(hit["line_end"])
            if not _line_matches_diff(diff_lines, rel, ls, le):
                continue
            if raw_lines_lazy is None:
                raw_lines_lazy = raw_bytes.decode("utf-8", errors="replace").splitlines()
            inline_reason = _check_inline_suppression(raw_lines_lazy, ls, hit["rule_id"])
            if inline_reason is not None:
                file_supp.append((hit["rule_id"], rel, ls, "inline", inline_reason))
                continue
            line_text = hit.get("line_text", "")
            fp_v1 = compute_fp_v1(hit["rule_id"], rel, line_text)
            if fp_v1 in active_baseline:
                file_matched_base.add(fp_v1)
                file_supp.append((hit["rule_id"], rel, ls, "baseline", "matched baseline fp_v1"))
                continue
            fp = hit["fp_legacy"]
            if fp in known_fps:
                file_supp.append((hit["rule_id"], rel, ls, "known", "matched known-findings.json"))
                continue
            snippet_hash = hashlib.sha256(" ".join(line_text.strip().split()).encode("utf-8")).hexdigest()[:16]
            file_cands.append(
                {
                    "card_id": "",
                    "repo": repo_name,
                    "rule_id": hit["rule_id"],
                    "pack": hit["pack"],
                    "title": hit["title"],
                    "category": hit["category"],
                    "severity": hit["severity"],
                    "file": rel,
                    "line_start": ls,
                    "line_end": le,
                    "symbol": hit["symbol"],
                    "snippet": hit["snippet"],
                    "fingerprint": fp,
                    "fp_v1": fp_v1,
                    "snippet_hash": snippet_hash,
                    "capability_provides": hit["capability_provides"],
                    "capability_requires": hit["capability_requires"],
                    "triage_questions": hit["triage_questions"],
                    "remediation_hint": hit["remediation_hint"],
                    "cwe": hit.get("cwe", ""),
                    "owasp": hit.get("owasp", ""),
                    "owasp_agentic": hit.get("owasp_agentic", ""),
                    "confidence": hit.get("confidence", "low"),
                }
            )
        meta["elapsed_ms"] = (time.monotonic() - f_start) * 1000.0
        return file_cands, file_supp, file_matched_base, meta

    worker_count = (os.cpu_count() or 1) if jobs == 0 else max(1, int(jobs))
    if worker_count > 1 and len(rel_files) > 1:
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            per_file_results = list(pool.map(_scan_one_file, rel_files))
    else:
        per_file_results = [_scan_one_file(rel) for rel in rel_files]

    candidates: list[dict[str, Any]] = []
    suppressed = 0
    file_timings: list[dict[str, Any]] = []
    rule_totals: dict[str, float] = {}
    cache_hits = 0
    cache_misses = 0
    oversized_files: list[str] = []
    timed_out_files: list[str] = []
    total_bytes = 0

    for file_cands, file_supp, file_matched_base, meta in per_file_results:
        for item in file_cands:
            item["card_id"] = f"CARD-{len(candidates) + 1:04d}"
            candidates.append(item)
        for rule_id, rel, ls, stype, reason in file_supp:
            suppressed += 1
            if suppressed_out is not None:
                suppressed_out.append(
                    {"rule_id": rule_id, "file": rel, "line": ls, "suppression_type": stype, "reason": reason}
                )
        if matched_baseline_out is not None:
            matched_baseline_out.update(file_matched_base)
        total_bytes += int(meta["size_bytes"])
        if meta["cache_hit"]:
            cache_hits += 1
        elif meta["size_bytes"] > 0 and not meta["skipped_oversized"]:
            cache_misses += 1
        if meta["skipped_oversized"]:
            oversized_files.append(meta["file"])
        if meta["timed_out"]:
            timed_out_files.append(meta["file"])
        if meta["elapsed_ms"] > 0:
            file_timings.append({"file": meta["file"], "elapsed_ms": round(meta["elapsed_ms"], 2), "size_bytes": meta["size_bytes"], "cache_hit": meta["cache_hit"]})
        for rid, ms in meta["rule_ms"].items():
            rule_totals[rid] = rule_totals.get(rid, 0.0) + ms

    if can_cache:
        _save_scan_cache(cache_dir, rules_sig, cached_files_out)

    if telemetry_out is not None:
        total_ms = (time.monotonic() - t_start) * 1000.0
        file_timings.sort(key=lambda x: x["elapsed_ms"], reverse=True)
        slowest_rules = sorted(
            ({"rule_id": k, "elapsed_ms": round(v, 2)} for k, v in rule_totals.items()),
            key=lambda x: x["elapsed_ms"],
            reverse=True,
        )
        telemetry_out.update(
            {
                "total_ms": round(total_ms, 2),
                "jobs": worker_count,
                "total_bytes": total_bytes,
                "cache_enabled": can_cache,
                "cache_hits": cache_hits,
                "cache_misses": cache_misses,
                "skipped_oversized_count": len(oversized_files),
                "skipped_oversized": oversized_files[:20],
                "timed_out_count": len(timed_out_files),
                "timed_out_files": timed_out_files[:20],
                "slowest_files": file_timings[:10],
                "slowest_rules": slowest_rules[:10],
            }
        )

    return candidates, suppressed


def _to_findings(candidates: list[dict[str, Any]], repo_name: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, c in enumerate(candidates, start=1):
        rec: dict[str, Any] = {
            "schema_version": "0.1.0",
            "id": f"RULE-{idx:04d}",
            "title": f"[{c['rule_id']}] {c['title']} ({c['file']})",
            "skill_source": "scan-rules",
            "category": c["category"],
            "severity": c["severity"],
            "confidence": c.get("confidence", "low"),
            "status": "lead",
            "target": {
                "repo": repo_name,
                "commit": "",
                "file": c["file"],
                "line_start": c["line_start"],
                "line_end": c["line_end"],
                "symbol": c["symbol"],
            },
            "evidence": {
                "summary": f"Rule {c['rule_id']} matched at {c['file']}:{c['line_start']}. Hint: {c['remediation_hint']}",
                "repro_command": None,
                "observed_output": None,
                "patch_reference": None,
            },
            "chain_links": [],
            "scrubbed": False,
        }
        if c.get("cwe"):
            rec["cwe"] = c["cwe"]
        if c.get("owasp"):
            rec["owasp"] = c["owasp"]
        if c.get("owasp_agentic"):
            rec["owasp_agentic"] = c["owasp_agentic"]
        if c.get("remediation_hint"):
            rec["remediation"] = c["remediation_hint"]
        records.append(rec)
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan a repo with deterministic multi-stack rule packs."
    )
    parser.add_argument("--repo", required=True, help="Path to target repository or worktree.")
    parser.add_argument("--repo-name", help="Optional logical repository name recorded in cards/findings.")
    parser.add_argument("--packs", default="auto", help="Comma-separated rule packs or 'auto'.")
    parser.add_argument("--scope", help="Optional scope.json from audit-worktree.")
    parser.add_argument("--known", help="Optional known-findings.json for fingerprint suppression.")
    parser.add_argument("--baseline", help="Optional baseline JSON path (fp_v1) to suppress existing findings.")
    parser.add_argument("--write-baseline", help="Optional path to write a versioned baseline JSON from active findings.")
    parser.add_argument("--baseline-owner", default="", help="Optional owner recorded on entries when using --write-baseline.")
    parser.add_argument("--baseline-reason", default="", help="Optional suppression reason recorded when using --write-baseline.")
    parser.add_argument("--baseline-expires", default="", help="Optional ISO expiry date (YYYY-MM-DD) when using --write-baseline.")
    parser.add_argument("--prune-baseline", action="store_true", help="Remove expired or stale (unmatched) entries from --baseline and write back.")
    parser.add_argument("--diff", dest="diff_ref", help="Optional git ref (e.g. origin/main, HEAD~1) to scan only changed lines.")
    parser.add_argument("--pr-guard", dest="pr_guard_ref", help="Optional git ref to check AI steering-file edits, reason-less suppressions, and test tampering.")
    parser.add_argument("--staged", action="store_true", help="Inspect staged git diff (--cached) for pre-commit scanning and PR guard.")
    parser.add_argument(
        "--fail-on",
        default=None,
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any active finding has severity >= threshold (default: none or policy fail_on).",
    )
    parser.add_argument("--plan", help="Optional audit-plan.json used when --packs auto.")
    parser.add_argument("--policy", help="Optional .appsec.toml policy file (auto-loads <repo>/.appsec.toml if present).")
    parser.add_argument("--include-tests", action="store_true", help="Include test/spec files skipped by default.")
    parser.add_argument("--jobs", type=int, default=1, help="Parallel worker threads (0 = auto CPU count, default: 1).")
    parser.add_argument("--cache", action="store_true", help="Enable incremental hash cache under <repo>/.appsec-cache/.")
    parser.add_argument("--cache-dir", default="", help="Custom incremental cache directory (implies --cache).")
    parser.add_argument("--no-cache", action="store_true", help="Disable incremental cache even if --cache is passed.")
    parser.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES, help="Skip files larger than N bytes (default: 2097152).")
    parser.add_argument("--file-timeout", type=float, default=DEFAULT_FILE_TIMEOUT_SEC, help="Per-file timeout budget in seconds (default: 5.0).")
    parser.add_argument("--timings", action="store_true", help="Print slowest files, slowest rules, and cache/size telemetry.")
    parser.add_argument("--strict", action="store_true", help="Deterministic strict mode: exit 3 if expired/invalid baseline entries exist.")
    parser.add_argument("--max-findings", type=int, default=-1, help="Noise-budget ratchet: exit 2 only if total active findings > N.")
    parser.add_argument("--report-suppressed", default="", help="Write dedicated JSON report of inline appsec-ignore suppressions with git-blame authors.")
    parser.add_argument("--out", required=True, help="Output path for candidates JSON.")
    parser.add_argument("--emit-cards", help="Optional path to write triage-cards.json array.")
    parser.add_argument("--emit-findings", help="Optional path to write schema-valid findings JSON array.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    repo_name = args.repo_name or repo.name
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    suppressed_list: list[dict[str, Any]] = []
    expired_baseline: list[dict[str, Any]] = []
    policy: dict[str, Any] = {
        "scan": {"exclude_paths": [], "fail_on": None},
        "baseline": {"max_age_days": None, "require_reason": False, "require_owner": False},
        "severity_overrides": {},
        "custom_rules": [],
    }
    try:
        policy_path = Path(args.policy).resolve() if args.policy else (repo / ".appsec.toml")
        policy = load_policy(policy_path)
        rel_files = _collect_files(repo, args.scope)
        exclude_globs = policy["scan"]["exclude_paths"]
        if exclude_globs:
            rel_files = [r for r in rel_files if not _matches_any_glob(r, exclude_globs)]
        known_fps = _load_known_fps(args.known)
        baseline_fps, expired_baseline = _load_baseline_entries(
            args.baseline, policy_baseline=policy.get("baseline")
        )
        diff_lines = None
        if args.diff_ref is not None:
            diff_lines = _compute_diff_changed_lines(repo, args.diff_ref, staged=bool(args.staged))
        elif args.staged:
            diff_lines = _compute_diff_changed_lines(repo, args.pr_guard_ref, staged=True)
        rules = _load_rule_packs(args.packs, args.plan)
        if policy["custom_rules"]:
            rules.extend(policy["custom_rules"])
        matched_baseline_fps: set[str] = set()
        telemetry: dict[str, Any] = {}
        resolved_cache_dir: Path | None = None
        if not args.no_cache:
            if args.cache_dir:
                resolved_cache_dir = Path(args.cache_dir).resolve()
            elif args.cache:
                resolved_cache_dir = (repo / ".appsec-cache").resolve()
        candidates, suppressed = scan_repo(
            repo,
            repo_name,
            rel_files,
            rules,
            known_fps,
            include_tests=bool(args.include_tests),
            baseline_fps=baseline_fps,
            diff_lines=diff_lines,
            suppressed_out=suppressed_list,
            matched_baseline_out=matched_baseline_fps,
            jobs=int(args.jobs),
            cache_dir=resolved_cache_dir,
            max_file_bytes=int(args.max_file_bytes),
            file_timeout=float(args.file_timeout),
            telemetry_out=telemetry,
        )
        if args.prune_baseline and args.baseline:
            bp = Path(args.baseline).resolve()
            bdata = json.loads(bp.read_text(encoding="utf-8"))
            orig_entries = bdata.get("entries", [])
            expired_fps = {e.get("fingerprint") for e in expired_baseline if isinstance(e, dict)}
            kept_entries = [
                e for e in orig_entries
                if isinstance(e, dict)
                and e.get("fingerprint") in matched_baseline_fps
                and e.get("fingerprint") not in expired_fps
            ]
            removed_count = len(orig_entries) - len(kept_entries)
            bdata["entries"] = kept_entries
            bp.write_text(json.dumps(bdata, indent=2) + "\n", encoding="utf-8", newline="\n")
            print(f"BASELINE_PRUNED: removed={removed_count} kept={len(kept_entries)} path={bp}")
        if policy["severity_overrides"]:
            for c in candidates:
                if c["rule_id"] in policy["severity_overrides"]:
                    c["severity"] = policy["severity_overrides"][c["rule_id"]]
        if args.pr_guard_ref is not None or args.staged:
            guard_diff_text = _run_git_diff(repo, args.pr_guard_ref, staged=bool(args.staged))
            candidates.extend(_evaluate_pr_guard(repo_name, guard_diff_text, len(candidates)))
        if args.write_baseline:
            _write_baseline(
                args.write_baseline,
                candidates,
                owner=args.baseline_owner.strip(),
                reason=args.baseline_reason.strip(),
                expires_at=args.baseline_expires.strip(),
            )
    except (OSError, json.JSONDecodeError, ValueError, re.error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo_name,
        "packs": args.packs,
        "files_scanned": len(rel_files),
        "rules_loaded": len(rules),
        "suppressed_count": suppressed,
        "suppressed": suppressed_list,
        "expired_baseline_count": len(expired_baseline),
        "expired_baseline": expired_baseline,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "timings": telemetry,
    }
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.report_suppressed:
        inline_items = [s for s in suppressed_list if s.get("suppression_type") == "inline"]
        enriched: list[dict[str, Any]] = []
        for s in inline_items:
            item = dict(s)
            author = ""
            rel_s = str(item.get("file") or "")
            ln_s = int(item.get("line") or 0)
            if rel_s and ln_s >= 1 and (repo / rel_s).is_file():
                try:
                    bp = subprocess.run(
                        ["git", "blame", "-L", f"{ln_s},{ln_s}", "--porcelain", "--", rel_s],
                        cwd=repo,
                        shell=False,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        capture_output=True,
                        timeout=5,
                        check=False,
                    )
                    if bp.returncode == 0:
                        for bl in bp.stdout.splitlines():
                            if bl.startswith("author "):
                                cand_a = bl[7:].strip()
                                if cand_a.lower() != "not committed yet":
                                    author = cand_a
                                break
                except (OSError, subprocess.SubprocessError):
                    pass
            item["author"] = author
            enriched.append(item)
        sp_out = Path(args.report_suppressed).resolve()
        sp_out.parent.mkdir(parents=True, exist_ok=True)
        sp_out.write_text(
            json.dumps({"schema_version": "1.0.0", "repo": repo_name, "inline_suppressed_count": len(enriched), "suppressions": enriched}, indent=2) + "\n",
            encoding="utf-8",
        )

    if args.emit_cards:
        cards_path = Path(args.emit_cards).resolve()
        cards_path.parent.mkdir(parents=True, exist_ok=True)
        cards_path.write_text(json.dumps(candidates, indent=2) + "\n", encoding="utf-8")

    if args.emit_findings:
        findings_path = Path(args.emit_findings).resolve()
        findings_path.parent.mkdir(parents=True, exist_ok=True)
        findings_path.write_text(
            json.dumps(_to_findings(candidates, repo_name), indent=2) + "\n", encoding="utf-8"
        )

    print(
        f"SCANNED: files={len(rel_files)} rules={len(rules)} "
        f"candidates={len(candidates)} suppressed={suppressed} out={out_path}"
    )
    if args.timings and telemetry:
        print(
            f"TIMINGS: total_ms={telemetry['total_ms']} jobs={telemetry['jobs']} bytes={telemetry['total_bytes']} "
            f"cache_hits={telemetry['cache_hits']} cache_misses={telemetry['cache_misses']} "
            f"oversized={telemetry['skipped_oversized_count']} timed_out={telemetry['timed_out_count']}"
        )
        for sf in telemetry["slowest_files"][:5]:
            print(f"  slow_file: {sf['elapsed_ms']:>7.2f}ms  {sf['size_bytes']:>8}B  hit={sf['cache_hit']}  {sf['file']}")
        for sr in telemetry["slowest_rules"][:5]:
            print(f"  slow_rule: {sr['elapsed_ms']:>7.2f}ms  {sr['rule_id']}")

    effective_fail_on = args.fail_on if args.fail_on is not None else (policy["scan"]["fail_on"] or "none")
    if effective_fail_on != "none":
        threshold = SEVERITY_RANK[effective_fail_on]
        if any(SEVERITY_RANK.get(str(c.get("severity", "info")), 0) >= threshold for c in candidates):
            return 2
    if args.max_findings >= 0 and len(candidates) > args.max_findings:
        print(f"RATCHET_FAIL: findings={len(candidates)} max_findings={args.max_findings}", file=sys.stderr)
        return 2
    if args.strict and expired_baseline:
        print(f"STRICT_DRIFT: expired_baseline_count={len(expired_baseline)}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

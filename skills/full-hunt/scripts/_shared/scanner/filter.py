"""Inline suppressions, fingerprinting, baseline diffing, and git PR-guard filters."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any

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


def _parse_unified_diff(
    diff_text: str,
) -> tuple[dict[str, set[int]], dict[str, list[tuple[int, str]]], dict[str, list[str]], set[str]]:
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


def compute_fp_v1(rule_id: str, rel_posix: str, line_text: str) -> str:
    """Compute deterministic SHA-256 fingerprint (fp_v1) for a rule hit."""
    norm_path = rel_posix.replace("\\", "/")
    while norm_path.startswith("./"):
        norm_path = norm_path[2:]
    normalized_line = " ".join(line_text.strip().split())
    basis = f"{rule_id}|{norm_path}|{normalized_line}"
    return "fp_v1:" + hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _evaluate_pr_guard(
    repo_name: str,
    diff_text: str,
    start_card_idx: int,
) -> list[dict[str, Any]]:
    changed, added, removed, deleted_files = _parse_unified_diff(diff_text)
    findings: list[dict[str, Any]] = []

    def _emit(
        rule_id: str,
        severity: str,
        title: str,
        category: str,
        rel: str,
        line_no: int,
        snippet: str,
        hint: str,
    ) -> None:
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


def _parse_inline_ignore(line: str) -> tuple[set[str], str] | None:
    m = IGNORE_DIRECTIVE_RE.search(line)
    if not m:
        return None
    raw_ids = re.sub(r"\s*(?:\*/|-->)\s*$", "", m.group(1)).strip()
    ids = {tok.strip().upper() for tok in raw_ids.split(",") if tok.strip()}
    if not ids:
        return None
    reason = re.sub(r"\s*(?:\*/|-->)\s*$", "", (m.group(2) or "").strip()).strip()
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
    paths = [tok.strip() for item in raw_list for tok in str(item).split(",") if tok.strip()]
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


def _load_known_fps(known_path: str | None) -> set[str]:
    if not known_path:
        return set()
    data = json.loads(Path(known_path).resolve().read_text(encoding="utf-8"))
    fps = data.get("fingerprints", [])
    if not isinstance(fps, list):
        raise ValueError("--known JSON 'fingerprints' must be an array.")
    return {str(fp) for fp in fps}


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

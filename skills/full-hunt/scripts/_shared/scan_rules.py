#!/usr/bin/env python3
"""Deterministic multi-stack rule-pack scanner with comment stripping."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from comment_stripper import strip_comments_preserve_lines  # noqa: E402

SCHEMA_VERSION = "0.2.0"
RULE_PACKS_DIR = SCRIPT_DIR / "rule_packs"

DEFAULT_EXCLUDED_DIRS = frozenset(
    {".git", "tests", "test", "__tests__", "mocks", "fixtures", "benchmarks", "docs", "vendor", "node_modules"}
)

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


def scan_repo(
    repo: Path,
    repo_name: str,
    rel_files: list[str],
    rules: list[dict[str, Any]],
    known_fps: set[str],
    include_tests: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    candidates: list[dict[str, Any]] = []
    suppressed = 0
    seen_card_keys: set[tuple[str, str, int]] = set()

    for rel in rel_files:
        if not include_tests and _matches_any_glob(rel, DEFAULT_TEST_FILE_GLOBS):
            continue
        full = (repo / rel).resolve()
        try:
            full.relative_to(repo)
        except ValueError:
            continue
        if not full.is_file() or _is_binary(full):
            continue

        applicable = [
            r
            for r in rules
            if _matches_any_glob(rel, r["file_globs"])
            and not _matches_any_glob(rel, r.get("exclude_globs", []))
        ]
        if not applicable:
            continue

        try:
            raw_text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        name_low = rel.rsplit("/", 1)[-1].lower()
        suffix = Path(rel).suffix.lower()
        is_config = suffix in CONFIG_EXTENSIONS or name_low.startswith("dockerfile")
        searchable = raw_text if is_config else strip_comments_preserve_lines(raw_text, rel)
        raw_lines = raw_text.splitlines()
        search_lines = searchable.splitlines()

        for rule in applicable:
            guard_re = rule["_guard_re"]
            if rule["id"] == "IAC-DOCKER-ROOT-001":
                if guard_re is not None and guard_re.search(raw_text) is not None:
                    continue
                match = rule["_re"].search(raw_text)
                if match is None:
                    continue
                line_no = raw_text.count("\n", 0, match.start()) + 1
                fp = f"{rel}:{rule['id']}"
                if fp in known_fps:
                    suppressed += 1
                    continue
                candidates.append(
                    {
                        "card_id": f"CARD-{len(candidates) + 1:04d}",
                        "repo": repo_name,
                        "rule_id": rule["id"],
                        "pack": rule["_pack"],
                        "title": rule["title"],
                        "category": rule["category"],
                        "severity": rule["default_severity"],
                        "file": rel,
                        "line_start": line_no,
                        "line_end": line_no,
                        "symbol": None,
                        "snippet": _make_snippet(raw_lines, line_no - 1),
                        "fingerprint": fp,
                        "capability_provides": list(rule.get("capability_provides", [])),
                        "capability_requires": list(rule.get("capability_requires", [])),
                        "triage_questions": list(rule.get("triage_questions", [])),
                        "remediation_hint": rule.get("remediation_hint", ""),
                    }
                )
                continue

            if rule.get("multiline"):
                for match in rule["_re"].finditer(searchable):
                    line_start = searchable.count("\n", 0, match.start()) + 1
                    end_pos = max(match.start(), match.end() - 1)
                    line_end = max(line_start, searchable.count("\n", 0, end_pos) + 1)
                    if guard_re is not None:
                        win_start = max(0, line_start - 13)
                        win_end = min(len(search_lines), line_end + 12)
                        window_text = "\n".join(search_lines[win_start:win_end])
                        if guard_re.search(window_text) is not None:
                            continue
                    dedup_key = (rule["id"], rel, line_start)
                    if dedup_key in seen_card_keys:
                        continue
                    seen_card_keys.add(dedup_key)
                    symbol = _find_symbol(raw_lines, line_start - 1) if not is_config else None
                    fp = f"{rel}:{rule['id']}:{symbol or line_start}"
                    if fp in known_fps:
                        suppressed += 1
                        continue
                    candidates.append(
                        {
                            "card_id": f"CARD-{len(candidates) + 1:04d}",
                            "repo": repo_name,
                            "rule_id": rule["id"],
                            "pack": rule["_pack"],
                            "title": rule["title"],
                            "category": rule["category"],
                            "severity": rule["default_severity"],
                            "file": rel,
                            "line_start": line_start,
                            "line_end": line_end,
                            "symbol": symbol,
                            "snippet": _make_snippet(raw_lines, line_start - 1),
                            "fingerprint": fp,
                            "capability_provides": list(rule.get("capability_provides", [])),
                            "capability_requires": list(rule.get("capability_requires", [])),
                            "triage_questions": list(rule.get("triage_questions", [])),
                            "remediation_hint": rule.get("remediation_hint", ""),
                        }
                    )
                continue

            for idx, sline in enumerate(search_lines):
                if rule["_re"].search(sline) is None:
                    continue
                if guard_re is not None:
                    win_start = max(0, idx - 12)
                    win_end = min(len(search_lines), idx + 13)
                    window_text = "\n".join(search_lines[win_start:win_end])
                    if guard_re.search(window_text) is not None:
                        continue

                line_no = idx + 1
                dedup_key = (rule["id"], rel, line_no)
                if dedup_key in seen_card_keys:
                    continue
                seen_card_keys.add(dedup_key)

                symbol = _find_symbol(raw_lines, idx) if not is_config else None
                fp = f"{rel}:{rule['id']}:{symbol or line_no}"
                if fp in known_fps:
                    suppressed += 1
                    continue

                candidates.append(
                    {
                        "card_id": f"CARD-{len(candidates) + 1:04d}",
                        "repo": repo_name,
                        "rule_id": rule["id"],
                        "pack": rule["_pack"],
                        "title": rule["title"],
                        "category": rule["category"],
                        "severity": rule["default_severity"],
                        "file": rel,
                        "line_start": line_no,
                        "line_end": line_no,
                        "symbol": symbol,
                        "snippet": _make_snippet(raw_lines, idx),
                        "fingerprint": fp,
                        "capability_provides": list(rule.get("capability_provides", [])),
                        "capability_requires": list(rule.get("capability_requires", [])),
                        "triage_questions": list(rule.get("triage_questions", [])),
                        "remediation_hint": rule.get("remediation_hint", ""),
                    }
                )

    return candidates, suppressed


def _to_findings(candidates: list[dict[str, Any]], repo_name: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, c in enumerate(candidates, start=1):
        records.append(
            {
                "schema_version": "0.1.0",
                "id": f"RULE-{idx:04d}",
                "title": f"[{c['rule_id']}] {c['title']} ({c['file']})",
                "skill_source": "scan-rules",
                "category": c["category"],
                "severity": c["severity"],
                "confidence": "low",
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
        )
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
    parser.add_argument("--plan", help="Optional audit-plan.json used when --packs auto.")
    parser.add_argument("--include-tests", action="store_true", help="Include test/spec files skipped by default.")
    parser.add_argument("--out", required=True, help="Output path for candidates JSON.")
    parser.add_argument("--emit-cards", help="Optional path to write triage-cards.json array.")
    parser.add_argument("--emit-findings", help="Optional path to write schema-valid findings JSON array.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    repo_name = args.repo_name or repo.name
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    try:
        rel_files = _collect_files(repo, args.scope)
        known_fps = _load_known_fps(args.known)
        rules = _load_rule_packs(args.packs, args.plan)
        candidates, suppressed = scan_repo(
            repo,
            repo_name,
            rel_files,
            rules,
            known_fps,
            include_tests=bool(args.include_tests),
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
        "candidate_count": len(candidates),
        "candidates": candidates,
    }
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

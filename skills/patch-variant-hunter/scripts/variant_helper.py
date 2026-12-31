#!/usr/bin/env python3
"""Defensive patch-context extraction and sibling variant scanner (regex + Python AST)."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

_VENDORED_SHARED = Path(__file__).resolve().parent / "_shared"
_ROOT_SHARED = Path(__file__).resolve().parents[3] / "shared"
_SHARED_DIR = _VENDORED_SHARED if _VENDORED_SHARED.is_dir() else _ROOT_SHARED
if _SHARED_DIR.is_dir() and str(_SHARED_DIR) not in sys.path:
    sys.path.insert(0, str(_SHARED_DIR))
try:
    from comment_stripper import strip_comments_preserve_lines  # noqa: E402
except ImportError:
    def strip_comments_preserve_lines(text: str, rel_path: str) -> str:  # type: ignore[misc]
        return text

SCHEMA_VERSION = "0.1.0"

DEFAULT_EXCLUDED_DIRS: set[str] = {
    ".git",
    "tests",
    "test",
    "__tests__",
    "mocks",
    "fixtures",
    "benchmarks",
    "docs",
    "vendor",
    "node_modules",
}

SYMBOL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]"),
)


def _run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


def _is_git_repo(repo: Path) -> bool:
    if not repo.is_dir():
        return False
    check = _run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    return check.returncode == 0 and check.stdout.strip() == "true"


def _parse_diff(diff_text: str) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    current_file: dict[str, Any] | None = None
    current_hunk: dict[str, Any] | None = None

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            parts = line.split()
            path_b = parts[3][2:] if len(parts) >= 4 and parts[3].startswith("b/") else ""
            path_a = parts[2][2:] if len(parts) >= 3 and parts[2].startswith("a/") else ""
            rel_path = path_b if path_b and path_b != "/dev/null" else path_a
            current_file = {"path": rel_path, "hunks": []}
            current_hunk = None
            files.append(current_file)
            continue

        if current_file is None:
            continue

        if line.startswith("+++ ") or line.startswith("--- "):
            candidate = line[4:].strip()
            if line.startswith("+++ ") and candidate.startswith("b/") and candidate != "/dev/null":
                current_file["path"] = candidate[2:]
            continue

        if line.startswith("@@ "):
            closing = line.find("@@", 3)
            enclosing = line[closing + 2 :].strip() if closing != -1 else ""
            current_hunk = {
                "header": line,
                "enclosing_symbol": enclosing or None,
                "added_lines": [],
                "removed_lines": [],
            }
            current_file["hunks"].append(current_hunk)
            continue

        if current_hunk is None:
            continue

        if line.startswith("+"):
            current_hunk["added_lines"].append(line[1:])
        elif line.startswith("-"):
            current_hunk["removed_lines"].append(line[1:])

    return files


def cmd_extract_patch(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    out_path = Path(args.out).resolve()

    if not _is_git_repo(repo):
        print(f"ERROR: not a git repository: {repo}", file=sys.stderr)
        return 1

    rev = _run_git(repo, ["rev-parse", "--verify", args.commit])
    if rev.returncode != 0:
        print(f"ERROR: could not verify commit {args.commit!r}: {rev.stderr.strip()}", file=sys.stderr)
        return 1
    commit_hash = rev.stdout.strip()

    subj_proc = _run_git(repo, ["show", "-s", "--format=%s", commit_hash])
    subject = subj_proc.stdout.strip() if subj_proc.returncode == 0 else ""

    show_proc = _run_git(
        repo,
        ["show", "--unified=5", "--no-color", "--format=fuller", commit_hash],
    )
    if show_proc.returncode != 0:
        print(f"ERROR: git show failed: {show_proc.stderr.strip()}", file=sys.stderr)
        return 1

    file_diffs = _parse_diff(show_proc.stdout)
    changed_files = sorted({entry["path"] for entry in file_diffs if entry["path"]})

    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "commit": commit_hash,
        "subject": subject,
        "changed_files": changed_files,
        "files": file_diffs,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"EXTRACTED: commit={commit_hash[:12]} changed_files={len(changed_files)} out={out_path}")
    return 0


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return True


def _find_enclosing_symbol(lines: list[str], zero_based_idx: int) -> str | None:
    for idx in range(zero_based_idx, -1, -1):
        line = lines[idx]
        for pattern in SYMBOL_PATTERNS:
            match = pattern.match(line)
            if match:
                return match.group(1)
    return None


def _expr_names(expr: ast.AST) -> list[str]:
    names: list[str] = []
    if isinstance(expr, ast.Name):
        names.append(expr.id)
    elif isinstance(expr, ast.Attribute):
        names.append(expr.attr)
        parts = [expr.attr]
        cur = expr.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            names.append(".".join(reversed(parts)))
    elif isinstance(expr, ast.Call):
        names.extend(_expr_names(expr.func))
    return names


def _matches_any_name(names: list[str], pattern: re.Pattern[str]) -> bool:
    return any(pattern.search(n) is not None for n in names)


def _scope_has_guard_ast(
    scope_node: ast.AST,
    guard_re: re.Pattern[str],
    is_module_scope: bool,
    sink_lineno: int,
) -> bool:
    if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for dec in scope_node.decorator_list:
            if _matches_any_name(_expr_names(dec), guard_re):
                return True

    def _walk_scope(node: ast.AST) -> bool:
        for child in ast.iter_child_nodes(node):
            # Do not leak guards from nested function/class definitions into outer scope.
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if (
                isinstance(child, ast.Call)
                and _matches_any_name(_expr_names(child.func), guard_re)
                and getattr(child, "lineno", sink_lineno) < sink_lineno
            ):
                return True
            if _walk_scope(child):
                return True
        return False

    return _walk_scope(scope_node)


def _scan_python_ast(
    source_text: str,
    rel: str,
    sink_re: re.Pattern[str],
    guard_re: re.Pattern[str] | None,
) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(source_text, filename=rel)
    except SyntaxError:
        return []

    lines = source_text.splitlines()
    raw_hits: list[dict[str, Any]] = []

    def _visit(node: ast.AST, scope_node: ast.AST, symbol: str | None, is_mod: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.iter_child_nodes(node):
                _visit(child, node, node.name, False)
            return
        if isinstance(node, ast.ClassDef):
            for child in ast.iter_child_nodes(node):
                _visit(child, scope_node, symbol, is_mod)
            return

        if isinstance(node, ast.Call) and _matches_any_name(_expr_names(node.func), sink_re):
            line_start = getattr(node, "lineno", 1)
            if guard_re is None or not _scope_has_guard_ast(scope_node, guard_re, is_mod, line_start):
                line_end = max(line_start, getattr(node, "end_lineno", line_start) or line_start)
                snippet = lines[line_start - 1].strip() if 1 <= line_start <= len(lines) else ""
                fp = f"{rel}:{symbol}" if symbol else f"{rel}:{line_start}"
                raw_hits.append(
                    {
                        "file": rel,
                        "line_start": line_start,
                        "line_end": line_end,
                        "symbol": symbol,
                        "snippet": snippet,
                        "fingerprint": fp,
                    }
                )

        for child in ast.iter_child_nodes(node):
            _visit(child, scope_node, symbol, is_mod)

    _visit(tree, tree, None, True)
    return raw_hits


def _collect_files(repo: Path, scope_path: str | None, exclude_files: set[str]) -> list[str]:
    if scope_path:
        scope_file = Path(scope_path).resolve()
        if not scope_file.is_file():
            raise ValueError(f"--scope file not found: {scope_file}")
        scope_data = json.loads(scope_file.read_text(encoding="utf-8"))
        in_scope = scope_data.get("in_scope")
        if not isinstance(in_scope, list):
            raise ValueError("--scope JSON must contain an 'in_scope' array.")
        files = [str(p).replace("\\", "/").lstrip("./") for p in in_scope]
    else:
        files = []
        for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in DEFAULT_EXCLUDED_DIRS)
            for filename in sorted(filenames):
                full_path = Path(dirpath) / filename
                if full_path.is_symlink():
                    continue
                rel = full_path.relative_to(repo).as_posix()
                files.append(rel)

    return sorted(f for f in set(files) if f not in exclude_files)


def _load_known_fingerprints(known_path: str | None) -> set[str]:
    if not known_path:
        return set()
    path = Path(known_path).resolve()
    if not path.is_file():
        raise ValueError(f"--known file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    fps = data.get("fingerprints", [])
    if not isinstance(fps, list):
        raise ValueError("--known JSON 'fingerprints' must be an array.")
    return {str(fp) for fp in fps}


def _build_findings(
    candidates: list[dict[str, Any]],
    repo_name: str,
    commit: str,
    patch_reference: str,
    sink_pattern: str,
    guard_pattern: str | None,
    window: int,
    ast_mode: bool,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, cand in enumerate(candidates, start=1):
        symbol = cand["symbol"]
        location = f"{cand['file']} ({symbol})" if symbol else cand["file"]
        mode_note = "ast-python" if ast_mode and cand["file"].lower().endswith(".py") else f"regex +/-{window} lines"
        guard_note = (
            f"without guard /{guard_pattern}/ ({mode_note})"
            if guard_pattern
            else f"matched sink pattern ({mode_note}, no exclude-guard supplied)"
        )
        summary = (
            f"Potential unpatched sibling at {location} line {cand['line_start']}: "
            f"matched /{sink_pattern}/ {guard_note}. "
            f"Fingerprint: {cand['fingerprint']}. "
            "Verify callers, middleware, and decorators before upgrading from lead."
        )
        findings.append(
            {
                "schema_version": SCHEMA_VERSION,
                "id": f"VAR-{idx:04d}",
                "title": f"Potential unpatched sibling in {location}",
                "skill_source": "patch-variant-hunter",
                "category": "variant-bug",
                "severity": "medium",
                "confidence": "low",
                "status": "lead",
                "target": {
                    "repo": repo_name,
                    "commit": commit,
                    "file": cand["file"],
                    "line_start": cand["line_start"],
                    "line_end": cand["line_end"],
                    "symbol": symbol,
                },
                "evidence": {
                    "summary": summary,
                    "repro_command": None,
                    "observed_output": None,
                    "patch_reference": patch_reference,
                },
                "chain_links": [],
                "scrubbed": False,
            }
        )
    return findings


def cmd_scan_siblings(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    out_path = Path(args.out).resolve()

    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1
    if args.window < 0:
        print("ERROR: --window must be >= 0", file=sys.stderr)
        return 1

    try:
        sink_re = re.compile(args.pattern)
        guard_re = re.compile(args.exclude_guard) if args.exclude_guard else None
    except re.error as exc:
        print(f"ERROR: invalid regex: {exc}", file=sys.stderr)
        return 1

    exclude_files: set[str] = set()
    if args.exclude_files:
        exclude_files = {
            item.strip().replace("\\", "/").lstrip("./")
            for item in args.exclude_files.split(",")
            if item.strip()
        }

    try:
        rel_files = _collect_files(repo, args.scope, exclude_files)
        known_fps = _load_known_fingerprints(args.known)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    head_commit = ""
    if _is_git_repo(repo):
        head_proc = _run_git(repo, ["rev-parse", "HEAD"])
        if head_proc.returncode == 0:
            head_commit = head_proc.stdout.strip()

    patch_reference = args.patch_commit or "manual-diff"
    candidates: list[dict[str, Any]] = []
    suppressed_count = 0

    for rel in rel_files:
        full_path = (repo / rel).resolve()
        try:
            full_path.relative_to(repo)
        except ValueError:
            continue
        if not full_path.is_file() or _is_binary(full_path):
            continue

        try:
            source_text = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if args.ast_python and rel.lower().endswith(".py"):
            hits = _scan_python_ast(source_text, rel, sink_re, guard_re)
            for hit in hits:
                if hit["fingerprint"] in known_fps:
                    suppressed_count += 1
                    continue
                candidates.append(hit)
            continue

        lines = (
            strip_comments_preserve_lines(source_text, rel)
            if args.strip_comments
            else source_text
        ).splitlines()
        raw_lines = source_text.splitlines()
        for idx, line in enumerate(lines):
            if sink_re.search(line) is None:
                continue

            if guard_re is not None:
                start = max(0, idx - args.window)
                end = min(len(lines), idx + args.window + 1)
                if any(guard_re.search(lines[w]) is not None for w in range(start, end)):
                    continue

            line_no = idx + 1
            symbol = _find_enclosing_symbol(raw_lines, idx)
            fingerprint = f"{rel}:{symbol}" if symbol else f"{rel}:{line_no}"
            if fingerprint in known_fps:
                suppressed_count += 1
                continue

            candidates.append(
                {
                    "file": rel,
                    "line_start": line_no,
                    "line_end": line_no,
                    "symbol": symbol,
                    "snippet": raw_lines[idx].strip(),
                    "fingerprint": fingerprint,
                }
            )

    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "commit": head_commit,
        "patch_reference": patch_reference,
        "pattern": args.pattern,
        "exclude_guard": args.exclude_guard,
        "ast_python": bool(args.ast_python),
        "window": args.window,
        "suppressed_count": suppressed_count,
        "candidate_count": len(candidates),
        "candidates": candidates,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.emit_findings:
        findings = _build_findings(
            candidates=candidates,
            repo_name=repo.name,
            commit=head_commit,
            patch_reference=patch_reference,
            sink_pattern=args.pattern,
            guard_pattern=args.exclude_guard,
            window=args.window,
            ast_mode=bool(args.ast_python),
        )
        findings_path = Path(args.emit_findings).resolve()
        findings_path.parent.mkdir(parents=True, exist_ok=True)
        findings_path.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    print(
        f"SCANNED: files={len(rel_files)} candidates={len(candidates)} "
        f"suppressed={suppressed_count} ast_python={bool(args.ast_python)} out={out_path}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract patch context and scan for unpatched sibling variants."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ext = sub.add_parser("extract-patch", help="Extract commit diff hunks and changed files.")
    ext.add_argument("--repo", required=True, help="Path to target git repository.")
    ext.add_argument("--commit", required=True, help="Commit hash, branch, or tag to inspect.")
    ext.add_argument("--out", required=True, help="Output path for patch-context JSON.")
    ext.set_defaults(func=cmd_extract_patch)

    scan = sub.add_parser("scan-siblings", help="Scan in-scope files for sink matches missing a guard.")
    scan.add_argument("--repo", required=True, help="Path to target repository or worktree.")
    scan.add_argument("--pattern", required=True, help="Regex matching the vulnerable sink or handler.")
    scan.add_argument("--exclude-guard", help="Regex matching the fix guard expected nearby.")
    scan.add_argument("--ast-python", action="store_true", help="Use stdlib AST call/decorator matching for .py files.")
    scan.add_argument("--strip-comments", action="store_true", help="Strip code comments before regex matching (JS/TS/Go/Rust/C/Java/Python).")
    scan.add_argument("--window", type=int, default=15, help="Line window around match for regex guard check (default: 15).")
    scan.add_argument("--scope", help="Optional scope.json generated by audit-worktree.")
    scan.add_argument("--known", help="Optional known-findings.json ledger for deduplication.")
    scan.add_argument("--patch-commit", help="Reference commit/PR identifier stored in patch_reference.")
    scan.add_argument("--exclude-files", help="Comma-separated relative paths to skip.")
    scan.add_argument("--out", required=True, help="Output path for candidates JSON.")
    scan.add_argument("--emit-findings", help="Optional path to emit schema-compliant findings JSON array.")
    scan.set_defaults(func=cmd_scan_siblings)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

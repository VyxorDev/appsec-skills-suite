#!/usr/bin/env python3
"""Isolate a target git repo in a detached worktree, strip agent rules, scan Unicode, and map scope."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

SCHEMA_VERSION = "0.1.0"

EXACT_INSTRUCTION_FILES: dict[str, str] = {
    "agents.md": "agents",
    "agents.override.md": "agents",
    "claude.md": "claude",
    "claude.local.md": "claude",
    "gemini.md": "gemini",
    "codex.md": "codex",
    ".cursorrules": "cursor",
    ".windsurfrules": "windsurf",
    ".clinerules": "cline",
    ".roorules": "roo",
}

EXCLUDED_DIRS: dict[str, str] = {
    "tests": "test_code",
    "test": "test_code",
    "__tests__": "test_code",
    "spec": "test_code",
    "specs": "test_code",
    "mocks": "mock_or_stub",
    "__mocks__": "mock_or_stub",
    "mock": "mock_or_stub",
    "stubs": "mock_or_stub",
    "fixtures": "fixture_data",
    "fixture": "fixture_data",
    "testdata": "fixture_data",
    "benchmarks": "benchmark",
    "benchmark": "benchmark",
    "bench": "benchmark",
    "perf": "benchmark",
    "docs": "documentation",
    "doc": "documentation",
    "documentation": "documentation",
    "examples": "example_code",
    "example": "example_code",
    "samples": "example_code",
    "demo": "example_code",
    "demos": "example_code",
    "vendor": "vendored_dependency",
    "third_party": "vendored_dependency",
    "third-party": "vendored_dependency",
    "external": "vendored_dependency",
    "node_modules": "dependency_or_cache",
    ".venv": "dependency_or_cache",
    "venv": "dependency_or_cache",
    "__pycache__": "dependency_or_cache",
    ".pytest_cache": "dependency_or_cache",
    ".mypy_cache": "dependency_or_cache",
    ".ruff_cache": "dependency_or_cache",
    "dist": "build_output",
    "build": "build_output",
    "target": "build_output",
    "out": "build_output",
    "coverage": "build_output",
    "htmlcov": "build_output",
}

LOCKFILES: set[str] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "poetry.lock",
    "uv.lock",
    "go.sum",
    "gemfile.lock",
    "composer.lock",
    "pipfile.lock",
}

BUILD_OUTPUT_SUFFIXES: tuple[str, ...] = (
    ".min.js",
    ".min.css",
    ".map",
    ".pyc",
    ".pyo",
)


def _run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        capture_output=True,
        check=False,
    )


def _chmod_and_retry(func: Callable[..., Any], target: str) -> None:
    os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
    func(target)


def _rmtree_safe(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        path.unlink(missing_ok=True)
        return

    if sys.version_info >= (3, 12):
        def _onexc(func: Callable[..., Any], target: str, _exc: BaseException) -> None:
            _chmod_and_retry(func, target)

        shutil.rmtree(path, onexc=_onexc)
    else:
        def _onerror(func: Callable[..., Any], target: str, _exc_info: Any) -> None:
            _chmod_and_retry(func, target)

        shutil.rmtree(path, onerror=_onerror)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return True


def _unicode_category(cp: int) -> str | None:
    if 0xE0000 <= cp <= 0xE007F:
        return "unicode_tag"
    if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp in (0x200E, 0x200F):
        return "bidi_control"
    if cp in (0x200B, 0x200C, 0x200D) or (0x2060 <= cp <= 0x2064):
        return "zero_width"
    return None


def _scan_hidden_unicode(worktree: Path) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    worktree_resolved = worktree.resolve()

    for dirpath, dirnames, filenames in os.walk(worktree_resolved, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            if full_path.is_symlink() or _is_binary(full_path):
                continue
            rel_posix = full_path.relative_to(worktree_resolved).as_posix()
            try:
                text = full_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            for line_no, line in enumerate(text.splitlines(), start=1):
                hits_by_cat: dict[str, list[str]] = {}
                for ch in line:
                    cp = ord(ch)
                    cat = _unicode_category(cp)
                    if cat is not None:
                        hits_by_cat.setdefault(cat, []).append(f"U+{cp:04X}")
                for cat in sorted(hits_by_cat):
                    codes = hits_by_cat[cat]
                    anomalies.append(
                        {
                            "file": rel_posix,
                            "line": line_no,
                            "category": cat,
                            "codepoints": sorted(set(codes)),
                            "count": len(codes),
                        }
                    )

    anomalies.sort(key=lambda item: (item["file"], item["line"], item["category"]))
    return anomalies


def _instruction_category(rel_posix: str) -> str | None:
    lower = rel_posix.lower()
    parts = lower.split("/")
    name = parts[-1]

    if name in EXACT_INSTRUCTION_FILES:
        return EXACT_INSTRUCTION_FILES[name]
    if name.startswith(".aider"):
        return "aider"
    if lower == ".gemini/gemini.md":
        return "gemini"
    if lower == ".github/copilot-instructions.md" or lower.startswith(".github/instructions/"):
        return "copilot"
    if lower.startswith(".cursor/rules/"):
        return "cursor"
    if lower.startswith(".windsurf/rules/"):
        return "windsurf"
    if lower.startswith(".cline/rules/") or lower.startswith(".clinerules/"):
        return "cline"
    if lower.startswith(".claude/rules/") or lower.startswith(".claude/commands/"):
        return "claude"
    return None


def _exclusion_reason(rel_posix: str) -> str | None:
    lower = rel_posix.lower()
    if lower.startswith(".github/workflows/"):
        return None

    parts = lower.split("/")
    name = parts[-1]
    parent_dirs = parts[:-1]

    for segment in parent_dirs:
        if segment in EXCLUDED_DIRS:
            return EXCLUDED_DIRS[segment]
    if name in LOCKFILES:
        return "lockfile"
    if name.endswith(BUILD_OUTPUT_SUFFIXES):
        return "build_output"
    return None


def _detect_stacks(rel_paths: list[str]) -> list[str]:
    stacks: set[str] = set()
    for rel in rel_paths:
        lower = rel.lower()
        name = lower.rsplit("/", 1)[-1]
        if lower.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            stacks.add("github-actions")
        if name.endswith(".py") or name in {"pyproject.toml", "setup.py"} or (
            name.startswith("requirements") and name.endswith(".txt")
        ):
            stacks.add("python")
        if name == "package.json" or name.endswith((".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")):
            stacks.add("node")
        if name == "cargo.toml" or name.endswith(".rs"):
            stacks.add("rust")
        if name == "go.mod" or name.endswith(".go"):
            stacks.add("go")
        if name in {"pom.xml", "build.gradle", "build.gradle.kts"} or name.endswith(".java"):
            stacks.add("java")
        if name == "cmakelists.txt" or name.endswith((".c", ".h", ".cpp", ".cc", ".hpp")):
            stacks.add("c-cpp")
        if name in {"dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml"}:
            stacks.add("docker")
        if name.endswith((".tf", ".tfvars")):
            stacks.add("terraform")
    return sorted(stacks)


def _strip_instruction_files(worktree: Path) -> list[dict[str, Any]]:
    removed: list[dict[str, Any]] = []
    worktree_resolved = worktree.resolve()

    for dirpath, dirnames, filenames in os.walk(worktree_resolved, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            rel_posix = full_path.relative_to(worktree_resolved).as_posix()
            category = _instruction_category(rel_posix)
            if category is None:
                continue

            if full_path.is_symlink():
                target_label = os.readlink(full_path)
                sha256 = hashlib.sha256(target_label.encode("utf-8", errors="replace")).hexdigest()
                full_path.unlink()
                removed.append(
                    {
                        "path": rel_posix,
                        "category": category,
                        "sha256": sha256,
                        "size_bytes": 0,
                        "action": "unlinked_symlink",
                    }
                )
                continue

            full_path.resolve().relative_to(worktree_resolved)
            sha256 = _sha256_file(full_path)
            size_bytes = full_path.stat().st_size
            try:
                os.chmod(full_path, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            full_path.unlink()
            removed.append(
                {
                    "path": rel_posix,
                    "category": category,
                    "sha256": sha256,
                    "size_bytes": size_bytes,
                    "action": "removed",
                }
            )

    removed.sort(key=lambda item: item["path"])
    return removed


def _build_scope(worktree: Path, repo_name: str, base_commit: str) -> dict[str, Any]:
    in_scope: list[str] = []
    excluded: list[dict[str, str]] = []
    all_files: list[str] = []

    worktree_resolved = worktree.resolve()
    for dirpath, dirnames, filenames in os.walk(worktree_resolved, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for filename in sorted(filenames):
            full_path = Path(dirpath) / filename
            rel_posix = full_path.relative_to(worktree_resolved).as_posix()
            all_files.append(rel_posix)
            reason = _exclusion_reason(rel_posix)
            if reason is None:
                in_scope.append(rel_posix)
            else:
                excluded.append({"path": rel_posix, "reason": reason})

    in_scope.sort()
    excluded.sort(key=lambda item: item["path"])
    stacks = _detect_stacks(all_files)

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo_name,
        "base_commit": base_commit,
        "worktree_path": worktree_resolved.as_posix(),
        "detected_stacks": stacks,
        "counts": {
            "total": len(all_files),
            "in_scope": len(in_scope),
            "excluded": len(excluded),
        },
        "in_scope": in_scope,
        "excluded": excluded,
    }


def _init_known_findings(out_dir: Path, known_path_arg: str | None) -> Path:
    dest = out_dir / "known-findings.json"
    if known_path_arg:
        src = Path(known_path_arg).resolve()
        if not src.is_file():
            raise ValueError(f"--known file not found: {src}")
        parsed = json.loads(src.read_text(encoding="utf-8"))
        dest.write_text(json.dumps(parsed, indent=2) + "\n", encoding="utf-8")
        return dest

    default_ledger = {
        "schema_version": SCHEMA_VERSION,
        "known_ids": [],
        "fingerprints": [],
    }
    dest.write_text(json.dumps(default_ledger, indent=2) + "\n", encoding="utf-8")
    return dest


def cmd_prepare(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    out_dir = Path(args.out).resolve()
    worktree = out_dir / "worktree"

    if not repo.is_dir():
        print(f"ERROR: target repo directory not found: {repo}", file=sys.stderr)
        return 1

    check = _run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if check.returncode != 0 or check.stdout.strip() != "true":
        print(f"ERROR: not a git repository: {repo}", file=sys.stderr)
        return 1

    if worktree.exists():
        print(f"ERROR: worktree destination already exists: {worktree}", file=sys.stderr)
        return 1

    rev = _run_git(repo, ["rev-parse", args.ref])
    if rev.returncode != 0:
        print(f"ERROR: could not resolve ref {args.ref!r}: {rev.stderr.strip()}", file=sys.stderr)
        return 1
    base_commit = rev.stdout.strip()

    out_dir.mkdir(parents=True, exist_ok=True)
    add_proc = _run_git(repo, ["worktree", "add", "--detach", str(worktree), args.ref])
    if add_proc.returncode != 0:
        print(f"ERROR: git worktree add failed: {add_proc.stderr.strip()}", file=sys.stderr)
        return 1

    try:
        removed = _strip_instruction_files(worktree)
        unicode_anomalies = _scan_hidden_unicode(worktree)
        hygiene = {
            "schema_version": SCHEMA_VERSION,
            "repo": repo.name,
            "base_commit": base_commit,
            "worktree_path": worktree.resolve().as_posix(),
            "stripped_count": len(removed),
            "stripped_files": removed,
            "unicode_anomaly_count": len(unicode_anomalies),
            "unicode_anomalies": unicode_anomalies,
        }
        (out_dir / "hygiene-report.json").write_text(
            json.dumps(hygiene, indent=2) + "\n", encoding="utf-8"
        )

        scope = _build_scope(worktree, repo.name, base_commit)
        (out_dir / "scope.json").write_text(
            json.dumps(scope, indent=2) + "\n", encoding="utf-8"
        )

        _init_known_findings(out_dir, args.known)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: prepare failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"PREPARED: worktree={worktree} stripped={len(removed)} "
        f"unicode_anomalies={len(unicode_anomalies)} "
        f"in_scope={scope['counts']['in_scope']} excluded={scope['counts']['excluded']}"
    )
    return 0


def cmd_cleanup(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    worktree = Path(args.worktree).resolve()

    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    if repo == worktree:
        print("ERROR: refusing to remove the main repository directory.", file=sys.stderr)
        return 1

    remove_proc = _run_git(repo, ["worktree", "remove", "--force", str(worktree)])
    if remove_proc.returncode != 0 and worktree.exists():
        print(f"WARN: git worktree remove returned {remove_proc.returncode}: {remove_proc.stderr.strip()}", file=sys.stderr)

    prune_proc = _run_git(repo, ["worktree", "prune"])
    if prune_proc.returncode != 0:
        print(f"ERROR: git worktree prune failed: {prune_proc.stderr.strip()}", file=sys.stderr)
        return 1

    if worktree.exists() or worktree.is_symlink():
        _rmtree_safe(worktree)

    print(f"CLEANED: removed={worktree}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Isolate a target git repo in a detached worktree for safe auditing."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    prep = sub.add_parser("prepare", help="Create detached worktree, strip rules, scan Unicode, map scope.")
    prep.add_argument("--repo", required=True, help="Path to target git repository.")
    prep.add_argument("--out", required=True, help="Output directory for worktree and reports.")
    prep.add_argument("--ref", default="HEAD", help="Git ref to check out detached (default: HEAD).")
    prep.add_argument("--known", help="Optional path to existing known-findings.json ledger.")
    prep.set_defaults(func=cmd_prepare)

    clean = sub.add_parser("cleanup", help="Remove isolated worktree and prune git metadata.")
    clean.add_argument("--repo", required=True, help="Path to target git repository.")
    clean.add_argument("--worktree", required=True, help="Path to isolated worktree directory.")
    clean.set_defaults(func=cmd_cleanup)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

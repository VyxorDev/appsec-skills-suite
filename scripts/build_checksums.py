#!/usr/bin/env python3
"""Generate or verify deterministic SHA256SUMS integrity manifest for appsec-skills-suite."""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INCLUDE_DIRS = ("shared", "skills", "scripts")
INCLUDE_FILES = ("action.yml", ".pre-commit-hooks.yaml", "appsec.py", "pyproject.toml")


def _sha256_file(path: Path) -> str:
    data = path.read_bytes()
    # Normalize CRLF -> LF for UTF-8 text files so SHA256SUMS is identical across Windows/macOS/Linux
    if b"\x00" not in data:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _collect_entries(root: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for dname in INCLUDE_DIRS:
        base = root / dname
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            for fname in sorted(filenames):
                if fname.endswith(".pyc"):
                    continue
                full = Path(dirpath) / fname
                if full.is_symlink():
                    continue
                rel = full.relative_to(root).as_posix()
                entries[rel] = _sha256_file(full)
    for fname in INCLUDE_FILES:
        full = root / fname
        if full.is_file():
            entries[fname] = _sha256_file(full)
    return dict(sorted(entries.items()))


def write_checksums(root: Path, manifest_path: Path) -> int:
    entries = _collect_entries(root)
    lines = [f"{digest}  {rel}\n" for rel, digest in entries.items()]
    manifest_path.write_text("".join(lines), encoding="utf-8", newline="\n")
    print(f"CHECKSUMS_WRITTEN: files={len(entries)} out={manifest_path}")
    return 0


def verify_checksums(root: Path, manifest_path: Path) -> int:
    if not manifest_path.is_file():
        print(f"ERROR: missing manifest: {manifest_path}", file=sys.stderr)
        return 2
    expected: dict[str, str] = {}
    for raw in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            print(f"ERROR: malformed checksum line: {line!r}", file=sys.stderr)
            return 2
        expected[parts[1]] = parts[0]

    actual = _collect_entries(root)
    modified = sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
    missing = sorted(expected.keys() - actual.keys())
    extra = sorted(actual.keys() - expected.keys())

    if modified or missing or extra:
        print(
            f"CHECKSUMS_FAIL: modified={len(modified)} missing={len(missing)} extra={len(extra)}",
            file=sys.stderr,
        )
        for m in modified:
            print(f"  MODIFIED: {m}", file=sys.stderr)
        for m in missing:
            print(f"  MISSING: {m}", file=sys.stderr)
        for e in extra:
            print(f"  EXTRA: {e}", file=sys.stderr)
        return 2

    print(f"CHECKSUMS_PASS: files={len(actual)} all hashes match {manifest_path.name}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify SHA256SUMS manifest.")
    parser.add_argument("--root", default=str(REPO_ROOT), help="Repository root directory.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Write SHA256SUMS.")
    mode.add_argument("--verify", action="store_true", help="Verify SHA256SUMS strictly (modified/missing/extra).")
    mode.add_argument("--check", action="store_true", help="Alias for --verify.")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    manifest = root / "SHA256SUMS"
    if args.write:
        return write_checksums(root, manifest)
    return verify_checksums(root, manifest)


if __name__ == "__main__":
    raise SystemExit(main())

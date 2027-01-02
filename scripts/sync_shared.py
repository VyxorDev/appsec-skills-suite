#!/usr/bin/env python3
"""Sync or strictly drift-check minimal vendored shared helpers via skills/<name>/deps.json."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SHARED_DIR = REPO_ROOT / "shared"
SKILLS_DIR = REPO_ROOT / "skills"


def _sha256(path: Path) -> str:
    data = path.read_bytes()
    if b"\x00" not in data:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _load_manifest(skill_dir: Path) -> list[str]:
    deps_file = skill_dir / "deps.json"
    if not deps_file.is_file():
        raise ValueError(f"missing deps.json manifest: {deps_file}")
    data = json.loads(deps_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"deps.json must be a JSON object: {deps_file}")

    rel_files: set[str] = set()
    for rel in data.get("shared_files", []):
        if not isinstance(rel, str) or ".." in rel.split("/") or rel.startswith("/"):
            raise ValueError(f"invalid shared_files entry {rel!r} in {deps_file}")
        rel_files.add(rel.replace("\\", "/"))

    for drel in data.get("shared_dirs", []):
        if not isinstance(drel, str) or ".." in drel.split("/") or drel.startswith("/"):
            raise ValueError(f"invalid shared_dirs entry {drel!r} in {deps_file}")
        src_dir = SHARED_DIR / drel
        if not src_dir.is_dir():
            raise ValueError(f"missing shared_dirs source {src_dir} referenced by {deps_file}")
        for p in sorted(src_dir.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".json"):
                if p.name == "__init__.py" and drel == "rule_packs":
                    continue
                rel_files.add(p.relative_to(SHARED_DIR).as_posix())
    return sorted(rel_files)


def _resolve_all_manifests() -> dict[str, list[str]]:
    manifest: dict[str, list[str]] = {}
    for skill_dir in sorted(p for p in SKILLS_DIR.iterdir() if p.is_dir()):
        manifest[skill_dir.name] = _load_manifest(skill_dir)
    return manifest


def _existing_vendored(dest_root: Path) -> set[str]:
    if not dest_root.is_dir():
        return set()
    found: set[str] = set()
    for p in dest_root.rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc"):
            found.add(p.relative_to(dest_root).as_posix())
    return found


def sync_all() -> int:
    try:
        manifest = _resolve_all_manifests()
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    copied = 0
    removed = 0
    for skill_name, rel_files in sorted(manifest.items()):
        dest_root = SKILLS_DIR / skill_name / "scripts" / "_shared"
        dest_root.mkdir(parents=True, exist_ok=True)
        expected = set(rel_files)
        for stale in sorted(_existing_vendored(dest_root) - expected):
            (dest_root / stale).unlink()
            removed += 1
        for rel in rel_files:
            src = SHARED_DIR / rel
            if not src.is_file():
                print(f"ERROR: missing source file: {src}", file=sys.stderr)
                return 1
            dst = dest_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            copied += 1
    print(f"SYNCED: skills={len(manifest)} files={copied} removed_stale={removed}")
    return 0


def check_drift(*, strict: bool = True) -> int:
    try:
        manifest = _resolve_all_manifests()
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"DRIFT_CHECK_FAIL: {exc}", file=sys.stderr)
        return 1

    drifted: list[str] = []
    for skill_name, rel_files in sorted(manifest.items()):
        dest_root = SKILLS_DIR / skill_name / "scripts" / "_shared"
        expected = set(rel_files)
        for rel in rel_files:
            src = SHARED_DIR / rel
            dst = dest_root / rel
            if not src.is_file():
                drifted.append(f"MISSING_SOURCE: shared/{rel}")
            elif not dst.is_file():
                drifted.append(f"MISSING_VENDORED: skills/{skill_name}/scripts/_shared/{rel}")
            elif _sha256(src) != _sha256(dst):
                drifted.append(f"DRIFT: skills/{skill_name}/scripts/_shared/{rel} differs from shared/{rel}")
        if strict:
            for extra in sorted(_existing_vendored(dest_root) - expected):
                drifted.append(f"EXTRA_VENDORED: skills/{skill_name}/scripts/_shared/{extra} not in deps.json")

    if drifted:
        print(f"DRIFT_CHECK_FAIL: {len(drifted)} issue(s)", file=sys.stderr)
        for line in drifted:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(f"DRIFT_CHECK_PASS: skills={len(manifest)} all vendored _shared/ files match deps.json and shared/")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync or strictly check minimal vendored _shared/ helpers via deps.json.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sync", action="store_true", help="Copy exact manifest files from shared/ into skills/<name>/scripts/_shared/ (default).")
    mode.add_argument("--check", action="store_true", help="Strictly verify zero drift and zero extra files against deps.json.")
    args = parser.parse_args(argv)
    if args.check:
        return check_drift(strict=True)
    return sync_all()


if __name__ == "__main__":
    raise SystemExit(main())

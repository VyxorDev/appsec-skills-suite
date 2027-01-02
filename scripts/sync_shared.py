#!/usr/bin/env python3
"""Sync or drift-check vendored shared helpers into skills/<name>/scripts/_shared/."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SHARED_DIR = REPO_ROOT / "shared"
SKILLS_DIR = REPO_ROOT / "skills"

SKILL_MANIFEST: dict[str, tuple[str, ...]] = {
    "audit-worktree": ("target_profiler.py", "check_gates.py"),
    "patch-variant-hunter": ("comment_stripper.py", "validate_finding.py", "finding-schema.json"),
    "boundary-breaker": ("validate_finding.py", "finding-schema.json"),
    "surface-probe": ("validate_finding.py", "finding-schema.json"),
    "chain-weaver": ("validate_finding.py", "finding-schema.json"),
    "repro-forge": ("validate_finding.py", "finding-schema.json", "check_gates.py"),
}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_manifest() -> dict[str, list[str]]:
    manifest: dict[str, list[str]] = {k: list(v) for k, v in SKILL_MANIFEST.items()}
    full_hunt_files: list[str] = []
    for p in sorted(SHARED_DIR.glob("*.py")):
        if p.name == "__init__.py":
            continue
        full_hunt_files.append(p.name)
    if (SHARED_DIR / "finding-schema.json").is_file():
        full_hunt_files.append("finding-schema.json")
    rule_packs_dir = SHARED_DIR / "rule_packs"
    if rule_packs_dir.is_dir():
        for p in sorted(rule_packs_dir.glob("*.json")):
            full_hunt_files.append(f"rule_packs/{p.name}")
    for subpkg in ("scanner", "taint"):
        pkg_dir = SHARED_DIR / subpkg
        if pkg_dir.is_dir():
            for p in sorted(pkg_dir.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".json"):
                    full_hunt_files.append(p.relative_to(SHARED_DIR).as_posix())
    manifest["full-hunt"] = full_hunt_files
    return manifest


def sync_all() -> int:
    manifest = _resolve_manifest()
    copied = 0
    for skill_name, rel_files in sorted(manifest.items()):
        dest_root = SKILLS_DIR / skill_name / "scripts" / "_shared"
        dest_root.mkdir(parents=True, exist_ok=True)
        for rel in rel_files:
            src = SHARED_DIR / rel
            if not src.is_file():
                print(f"ERROR: missing source file: {src}", file=sys.stderr)
                return 1
            dst = dest_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            copied += 1
    print(f"SYNCED: skills={len(manifest)} files={copied}")
    return 0


def check_drift() -> int:
    manifest = _resolve_manifest()
    drifted: list[str] = []
    for skill_name, rel_files in sorted(manifest.items()):
        dest_root = SKILLS_DIR / skill_name / "scripts" / "_shared"
        for rel in rel_files:
            src = SHARED_DIR / rel
            dst = dest_root / rel
            if not src.is_file():
                drifted.append(f"MISSING_SOURCE: shared/{rel}")
            elif not dst.is_file():
                drifted.append(f"MISSING_VENDORED: skills/{skill_name}/scripts/_shared/{rel}")
            elif _sha256(src) != _sha256(dst):
                drifted.append(f"DRIFT: skills/{skill_name}/scripts/_shared/{rel} differs from shared/{rel}")
    if drifted:
        print(f"DRIFT_CHECK_FAIL: {len(drifted)} issue(s)", file=sys.stderr)
        for line in drifted:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(f"DRIFT_CHECK_PASS: skills={len(manifest)} all vendored _shared/ files match shared/")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync or check vendored _shared/ helpers for all skills.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sync", action="store_true", help="Copy required files from shared/ into skills/<name>/scripts/_shared/ (default).")
    mode.add_argument("--check", action="store_true", help="Check for drift between shared/ and vendored _shared/ copies.")
    args = parser.parse_args(argv)
    if args.check:
        return check_drift()
    return sync_all()


if __name__ == "__main__":
    raise SystemExit(main())

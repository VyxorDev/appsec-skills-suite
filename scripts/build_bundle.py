#!/usr/bin/env python3
"""Build or verify the optional all-in-one bundle at dist/appsec-suite-bundle/."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SHARED_DIR = REPO_ROOT / "shared"
SKILLS_DIR = REPO_ROOT / "skills"
BUNDLE_DIR = REPO_ROOT / "dist" / "appsec-suite-bundle"

KEY_REFERENCES: tuple[tuple[str, str], ...] = (
    ("audit-worktree", "instruction-files-list.md"),
    ("chain-weaver", "capability-taxonomy.md"),
    ("surface-probe", "web-api-checklist.md"),
)

BUNDLE_SKILL_MD = """---
name: appsec-suite-bundle
description: All-in-one defensive AppSec audit bundle combining audit-worktree, patch-variant-hunter, boundary-breaker, surface-probe, chain-weaver, repro-forge, and full-hunt with vendored stdlib helpers and rule packs. Use when installing the entire suite as a single folder. Do NOT use for unauthorized scanning or offensive exploit delivery.
license: MIT
compatibility: "Requires Python 3.11+ and git (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "3.3.0"
---

# appsec-suite-bundle

Optional single-folder distribution of `VyxorDev/appsec-skills-suite`. All scripts are zero-dependency Python 3.11+ stdlib tools bundled under `scripts/`.

## Pipeline Stages & Gates

| Stage | Script | Gate Command |
| --- | --- | --- |
| 0. Isolate & Plan | `scripts/prepare_worktree.py` + `scripts/shared/target_profiler.py` | `python scripts/shared/check_gates.py --stage prep --dir <audit_dir>` |
| 1A. Rule Scan | `scripts/shared/scan_rules.py` (`scripts/shared/rule_packs/`) | `python scripts/shared/check_gates.py --stage scan --dir <audit_dir>` |
| 1A. Variants | `scripts/variant_helper.py` | `python scripts/shared/validate_finding.py <audit_dir>/leads-variants.json` |
| 1B. Boundaries | `scripts/boundary_harness.py` | `python scripts/shared/validate_finding.py <audit_dir>/leads-boundary.json` |
| 1C. Web/API | `scripts/probe_surface.py` | `python scripts/shared/validate_finding.py <audit_dir>/leads-api.json` |
| 2. Micro-Triage | `scripts/shared/triage_queue.py` | `python scripts/shared/check_gates.py --stage triage --dir <audit_dir>` |
| 3. Chain Discovery | `scripts/chain_graph.py` | `python scripts/shared/check_gates.py --stage chain --dir <audit_dir>` |
| 4. Scrub & Repro | `scripts/scrub.py` | `python scripts/shared/check_gates.py --stage scrub --dir <audit_dir>` |
| 5. SARIF Export | `scripts/shared/export_sarif.py` | `python scripts/shared/check_gates.py --stage sarif --dir <audit_dir>` |
| 5B. Posture Matrix | `scripts/shared/map_frameworks.py` | `python scripts/shared/check_gates.py --stage posture --dir <audit_dir>` |
| 5C. NHI Audit | `scripts/shared/audit_nhi.py` | `python scripts/shared/audit_nhi.py --repo <target_repo>` |
| 5D. Dep Reachability | `scripts/shared/dep_reachability.py` | `python scripts/shared/dep_reachability.py --repo <target_repo>` |
| 6. Teardown | `scripts/prepare_worktree.py cleanup` | Mandatory even if an earlier stage fails |

## References

- [references/instruction-files-list.md](references/instruction-files-list.md) — stripped AI instruction paths and hidden Unicode risks
- [references/capability-taxonomy.md](references/capability-taxonomy.md) — canonical tags for `chain_graph.py --strict-tags`
- [references/web-api-checklist.md](references/web-api-checklist.md) — passive HTTP/CORS/cookie triage rules
"""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_skill_scripts() -> list[Path]:
    scripts: list[Path] = []
    for p in sorted(SKILLS_DIR.glob("*/scripts/*.py")):
        if p.is_file():
            scripts.append(p)
    return scripts


def build_bundle() -> int:
    if BUNDLE_DIR.exists():
        shutil.rmtree(BUNDLE_DIR)
    (BUNDLE_DIR / "scripts" / "shared" / "rule_packs").mkdir(parents=True, exist_ok=True)
    (BUNDLE_DIR / "references").mkdir(parents=True, exist_ok=True)

    (BUNDLE_DIR / "SKILL.md").write_text(BUNDLE_SKILL_MD, encoding="utf-8")

    count = 1
    for script in _collect_skill_scripts():
        shutil.copyfile(script, BUNDLE_DIR / "scripts" / script.name)
        count += 1

    for p in sorted(SHARED_DIR.glob("*.py")):
        if p.name == "__init__.py":
            continue
        shutil.copyfile(p, BUNDLE_DIR / "scripts" / "shared" / p.name)
        count += 1

    schema = SHARED_DIR / "finding-schema.json"
    if schema.is_file():
        shutil.copyfile(schema, BUNDLE_DIR / "scripts" / "shared" / schema.name)
        count += 1

    for p in sorted((SHARED_DIR / "rule_packs").glob("*.json")):
        shutil.copyfile(p, BUNDLE_DIR / "scripts" / "shared" / "rule_packs" / p.name)
        count += 1

    for subpkg in ("scanner", "taint"):
        pkg_dir = SHARED_DIR / subpkg
        if pkg_dir.is_dir():
            for p in sorted(pkg_dir.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".json"):
                    rel = p.relative_to(SHARED_DIR)
                    dst = BUNDLE_DIR / "scripts" / "shared" / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(p, dst)
                    count += 1

    for skill_name, ref_name in KEY_REFERENCES:
        src = SKILLS_DIR / skill_name / "references" / ref_name
        if not src.is_file():
            print(f"ERROR: missing reference file: {src}", file=sys.stderr)
            return 1
        shutil.copyfile(src, BUNDLE_DIR / "references" / ref_name)
        count += 1

    print(f"BUNDLE_BUILT: dir={BUNDLE_DIR} files={count}")
    return 0


def check_bundle() -> int:
    issues: list[str] = []
    skill_md = BUNDLE_DIR / "SKILL.md"
    if not skill_md.is_file():
        issues.append("MISSING: dist/appsec-suite-bundle/SKILL.md")
    elif skill_md.read_text(encoding="utf-8") != BUNDLE_SKILL_MD:
        issues.append("DRIFT: dist/appsec-suite-bundle/SKILL.md")

    for script in _collect_skill_scripts():
        dst = BUNDLE_DIR / "scripts" / script.name
        if not dst.is_file() or _sha256(script) != _sha256(dst):
            issues.append(f"DRIFT: scripts/{script.name}")

    for p in sorted(SHARED_DIR.glob("*.py")):
        if p.name == "__init__.py":
            continue
        dst = BUNDLE_DIR / "scripts" / "shared" / p.name
        if not dst.is_file() or _sha256(p) != _sha256(dst):
            issues.append(f"DRIFT: scripts/shared/{p.name}")

    schema = SHARED_DIR / "finding-schema.json"
    dst_schema = BUNDLE_DIR / "scripts" / "shared" / "finding-schema.json"
    if schema.is_file() and (not dst_schema.is_file() or _sha256(schema) != _sha256(dst_schema)):
        issues.append("DRIFT: scripts/shared/finding-schema.json")

    for p in sorted((SHARED_DIR / "rule_packs").glob("*.json")):
        dst = BUNDLE_DIR / "scripts" / "shared" / "rule_packs" / p.name
        if not dst.is_file() or _sha256(p) != _sha256(dst):
            issues.append(f"DRIFT: scripts/shared/rule_packs/{p.name}")

    for subpkg in ("scanner", "taint"):
        pkg_dir = SHARED_DIR / subpkg
        if pkg_dir.is_dir():
            for p in sorted(pkg_dir.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".json"):
                    rel = p.relative_to(SHARED_DIR)
                    dst = BUNDLE_DIR / "scripts" / "shared" / rel
                    if not dst.is_file() or _sha256(p) != _sha256(dst):
                        issues.append(f"DRIFT: scripts/shared/{rel.as_posix()}")

    for skill_name, ref_name in KEY_REFERENCES:
        src = SKILLS_DIR / skill_name / "references" / ref_name
        dst = BUNDLE_DIR / "references" / ref_name
        if not src.is_file() or not dst.is_file() or _sha256(src) != _sha256(dst):
            issues.append(f"DRIFT: references/{ref_name}")

    if issues:
        print(f"BUNDLE_CHECK_FAIL: {len(issues)} issue(s)", file=sys.stderr)
        for item in issues:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print(f"BUNDLE_CHECK_PASS: {BUNDLE_DIR} is up to date")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or check dist/appsec-suite-bundle/.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build", action="store_true", help="Build the bundle (default).")
    mode.add_argument("--check", action="store_true", help="Verify the bundle matches source files.")
    args = parser.parse_args(argv)
    if args.check:
        return check_bundle()
    return build_bundle()


if __name__ == "__main__":
    raise SystemExit(main())

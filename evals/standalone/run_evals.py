#!/usr/bin/env python3
"""Standalone install verification: copy each skill without root shared/, validate, smoke-test --help, and drift-check."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILLS_DIR = REPO_ROOT / "skills"
VALIDATE_SKILL = REPO_ROOT / "shared" / "validate_skill.py"
SYNC_SHARED = REPO_ROOT / "scripts" / "sync_shared.py"
TMP_ROOT = REPO_ROOT / ".tmp" / "standalone-eval"

PRIMARY_SCRIPTS: dict[str, tuple[str, ...]] = {
    "audit-worktree": ("scripts/prepare_worktree.py", "scripts/_shared/target_profiler.py", "scripts/_shared/check_gates.py"),
    "patch-variant-hunter": ("scripts/variant_helper.py", "scripts/_shared/validate_finding.py"),
    "boundary-breaker": ("scripts/boundary_harness.py", "scripts/_shared/validate_finding.py"),
    "surface-probe": ("scripts/probe_surface.py", "scripts/_shared/validate_finding.py"),
    "chain-weaver": ("scripts/chain_graph.py", "scripts/_shared/validate_finding.py"),
    "repro-forge": ("scripts/scrub.py", "scripts/_shared/validate_finding.py", "scripts/_shared/check_gates.py"),
    "full-hunt": ("scripts/_shared/scan_rules.py", "scripts/_shared/triage_queue.py", "scripts/_shared/export_sarif.py", "scripts/_shared/check_gates.py"),
}


def main() -> int:
    if TMP_ROOT.exists():
        shutil.rmtree(TMP_ROOT)
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []
    passed_skills = 0

    try:
        for skill_name, scripts in sorted(PRIMARY_SCRIPTS.items()):
            src = SKILLS_DIR / skill_name
            isolated = TMP_ROOT / skill_name
            shutil.copytree(src, isolated)

            # 1. Validate isolated SKILL.md without root shared/
            val = subprocess.run(
                [sys.executable, str(VALIDATE_SKILL), str(isolated)],
                cwd=isolated,
                text=True,
                capture_output=True,
                check=False,
            )
            if val.returncode != 0:
                failures.append(f"validate_skill failed for {skill_name}: {val.stdout.strip()} {val.stderr.strip()}")
                continue

            # 2. Smoke-test --help on primary scripts from the isolated directory
            script_ok = True
            for rel_script in scripts:
                proc = subprocess.run(
                    [sys.executable, str(isolated / rel_script), "--help"],
                    cwd=isolated,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                if proc.returncode != 0:
                    failures.append(f"--help failed for {skill_name}/{rel_script}: {proc.stderr.strip()}")
                    script_ok = False
            if script_ok:
                passed_skills += 1
                print(f"PASS standalone [{skill_name}] ({len(scripts)} script(s))")

        # 3. Run drift guard
        drift = subprocess.run(
            [sys.executable, str(SYNC_SHARED), "--check"],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        if drift.stdout:
            print(drift.stdout.rstrip())
        if drift.returncode != 0:
            failures.append(f"sync_shared --check failed: {drift.stderr.strip()}")
    finally:
        if TMP_ROOT.exists():
            shutil.rmtree(TMP_ROOT)

    if failures:
        for msg in failures:
            print(f"FAIL: {msg}", file=sys.stderr)
        return 1

    print(f"STANDALONE_EVAL_PASS: {passed_skills}/{len(PRIMARY_SCRIPTS)} skills verified standalone + zero drift")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

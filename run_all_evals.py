#!/usr/bin/env python3
"""Root runner executing all AAIF checks, schema/SARIF evals, skill evals, parity, and E2E pipeline."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent

SUITES: tuple[tuple[str, list[str]], ...] = (
    ("aaif-skill-linter", [sys.executable, "shared/validate_skill.py", "skills"]),
    ("schema-and-sarif", [sys.executable, "evals/schema/run_schema_evals.py"]),
    ("audit-worktree", [sys.executable, "evals/audit-worktree/run_evals.py"]),
    ("patch-variant-hunter", [sys.executable, "evals/patch-variant-hunter/run_evals.py"]),
    ("boundary-breaker", [sys.executable, "evals/boundary-breaker/run_evals.py"]),
    ("surface-probe", [sys.executable, "evals/surface-probe/run_evals.py"]),
    ("chain-weaver", [sys.executable, "evals/chain-weaver/run_evals.py"]),
    ("repro-forge", [sys.executable, "evals/repro-forge/run_evals.py"]),
    ("small-model-parity", [sys.executable, "evals/parity/run_parity_evals.py"]),
    ("rule-regression-matrix", [sys.executable, "evals/regression/run_evals.py"]),
    ("c-ffi-memory", [sys.executable, "evals/c-ffi-memory/run_evals.py"]),
    ("baseline-and-diff", [sys.executable, "evals/baseline-diff/run_evals.py"]),
    ("mcp-server-stdio", [sys.executable, "evals/mcp/run_evals.py"]),
    ("mcp-audit-and-pins", [sys.executable, "evals/mcp-audit/run_evals.py"]),
    ("dep-slopsquat-check", [sys.executable, "evals/deps/run_evals.py"]),
    ("ast-taint-engine", [sys.executable, "evals/ast-taint/run_evals.py"]),
    ("cbom-pqc-readiness", [sys.executable, "evals/cbom/run_evals.py"]),
    ("api-contracts", [sys.executable, "evals/api-contracts/run_evals.py"]),
    ("iac-auditor", [sys.executable, "evals/iac/run_evals.py"]),
    ("provenance-and-vex", [sys.executable, "evals/provenance-vex/run_evals.py"]),
    ("posture-and-licenses", [sys.executable, "evals/posture-licenses/run_evals.py"]),
    ("safe-autofix", [sys.executable, "evals/autofix/run_evals.py"]),
    ("policy-and-rich-sarif", [sys.executable, "evals/policy/run_evals.py"]),
    ("agent-configs", [sys.executable, "evals/agent-configs/run_evals.py"]),
    ("secrets-engine", [sys.executable, "evals/secrets/run_evals.py"]),
    ("aibom-cdx17", [sys.executable, "evals/aibom/run_evals.py"]),
    ("gha-workflows", [sys.executable, "evals/workflows/run_evals.py"]),
    ("self-integrity", [sys.executable, "evals/integrity/run_evals.py"]),
    ("unified-cli", [sys.executable, "evals/cli/run_evals.py"]),
    ("standalone-install", [sys.executable, "evals/standalone/run_evals.py"]),
    ("e2e-pipeline", [sys.executable, "evals/e2e/run_pipeline_eval.py"]),
    ("mcp-poisoning-and-drift", [sys.executable, "evals/mcp-poisoning/run_evals.py"]),
    ("nhi-inventory-audit", [sys.executable, "evals/nhi-audit/run_evals.py"]),
    ("ast-taint-v2-interproc", [sys.executable, "evals/ast-taint-v2/run_evals.py"]),
    ("dep-reachability-vex", [sys.executable, "evals/dep-reachability/run_evals.py"]),
    ("framework-posture-matrix", [sys.executable, "evals/framework-posture/run_evals.py"]),
    ("benchmark-harness", [sys.executable, "evals/benchmark/run_evals.py"]),
    ("v29-hardening-units", [sys.executable, "evals/v29-hardening/run_evals.py"]),
    ("v3-release-checks", [sys.executable, "evals/v3-release/run_evals.py"]),
    ("redos-guard", [sys.executable, "evals/redos/run_evals.py"]),
    ("v32-engineering-checks", [sys.executable, "evals/v32-engineering/run_evals.py"]),
    ("v33-features", [sys.executable, "evals/v33-features/run_evals.py"]),
    ("v34-features", [sys.executable, "evals/v34-features/run_evals.py"]),
    ("v35-features", [sys.executable, "evals/v35-features/run_evals.py"]),
    ("v36-features", [sys.executable, "evals/v36-features/run_evals.py"]),
    ("v37-features", [sys.executable, "evals/v37-features/run_evals.py"]),
    ("v38-reasoning", [sys.executable, "evals/v38-reasoning/run_evals.py"]),
)


def main() -> int:
    rows: list[tuple[str, str, float]] = []
    failed = 0

    for name, cmd in SUITES:
        print(f"=== [{name}] ===")
        start = time.monotonic()
        proc = subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)
        elapsed = time.monotonic() - start
        if proc.stdout:
            print(proc.stdout.rstrip())
        if proc.stderr:
            print(proc.stderr.rstrip(), file=sys.stderr)
        status = "PASS" if proc.returncode == 0 else "FAIL"
        if proc.returncode != 0:
            failed += 1
        rows.append((name, status, elapsed))

    print("\n=== SUMMARY ===")
    print(f"{'Suite':<24} {'Status':<8} {'Duration':>8}")
    print("-" * 42)
    total_time = 0.0
    for name, status, elapsed in rows:
        total_time += elapsed
        print(f"{name:<24} {status:<8} {elapsed:>7.2f}s")
    print("-" * 42)
    print(f"{'TOTAL':<24} {len(rows) - failed}/{len(rows):<6} {total_time:>7.2f}s")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

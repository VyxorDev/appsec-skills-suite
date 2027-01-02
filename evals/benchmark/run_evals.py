#!/usr/bin/env python3
"""Smoke eval for the rule-pack precision/recall benchmark harness."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="eval-bench-") as tmp:
        out_path = Path(tmp) / "bench.json"
        proc = subprocess.run(
            [
                sys.executable,
                "shared/benchmark.py",
                "--out",
                str(out_path),
                "--min-precision",
                "0.8",
                "--min-recall",
                "0.8",
            ],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            print(f"FAIL: benchmark exited {proc.returncode}: {proc.stderr or proc.stdout}", file=sys.stderr)
            return 1
        data = json.loads(out_path.read_text(encoding="utf-8"))
        assert data["cases_run"] >= 32, f"expected >=32 cases, got {data['cases_run']}"
        assert len(data["by_pack"]) == 8, f"expected 8 packs, got {sorted(data['by_pack'])}"
        assert data["passed"] is True
        assert data["overall"]["precision"] >= 0.8
        assert data["overall"]["recall"] >= 0.8
        print(f"PASS: benchmark ({data['cases_run']} cases, P={data['overall']['precision']}, R={data['overall']['recall']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

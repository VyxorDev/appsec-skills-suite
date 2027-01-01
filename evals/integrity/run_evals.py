#!/usr/bin/env python3
"""Eval suite for scripts/build_checksums.py (SHA256SUMS --write, --verify, tamper detection)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_CS = REPO_ROOT / "scripts" / "build_checksums.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-cs-"))
    try:
        (tmp / "shared").mkdir()
        (tmp / "skills").mkdir()
        (tmp / "scripts").mkdir()
        target_f = tmp / "shared" / "sample.py"
        target_f.write_text("print('ok')\n", encoding="utf-8")
        (tmp / "action.yml").write_text("name: test\n", encoding="utf-8")

        pw = _run([sys.executable, str(BUILD_CS), "--root", str(tmp), "--write"])
        assert pw.returncode == 0, pw.stderr
        pv_ok = _run([sys.executable, str(BUILD_CS), "--root", str(tmp), "--verify"])
        assert pv_ok.returncode == 0, pv_ok.stderr

        # Tamper file -> must exit 2
        target_f.write_text("print('tampered')\n", encoding="utf-8")
        pv_bad = _run([sys.executable, str(BUILD_CS), "--root", str(tmp), "--verify"])
        assert pv_bad.returncode == 2 and "MODIFIED:" in pv_bad.stderr, pv_bad.stderr
        print("PASS: SHA256SUMS --write -> --verify passed and tamper detected with exit 2")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

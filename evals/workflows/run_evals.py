#!/usr/bin/env python3
"""Eval suite for shared/audit_workflows.py (all 6 GHA rules + clean SHA-pinned control)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_WF = REPO_ROOT / "shared" / "audit_workflows.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-gha-"))
    try:
        bad = tmp / "bad"
        (bad / ".github" / "workflows").mkdir(parents=True)
        (bad / ".github" / "workflows" / "bad.yml").write_text(
            "name: bad\n"
            "on:\n"
            "  pull_request_target:\n"
            "jobs:\n"
            "  pwn:\n"
            "    runs-on: self-hosted\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            "      - run: echo \"${{ github.event.issue.title }}\"\n"
            "      - run: echo \"${{ secrets.MY_TOKEN }}\"\n",
            encoding="utf-8",
        )
        out_bad = tmp / "bad.json"
        pb = _run([sys.executable, str(AUDIT_WF), "--repo", str(bad), "--out", str(out_bad), "--fail-on", "high"])
        assert pb.returncode == 2
        rules = {f["rule_id"] for f in json.loads(out_bad.read_text(encoding="utf-8"))["findings"]}
        expected = {"GHA-PIN-001", "GHA-PWN-001", "GHA-PERM-001", "GHA-RUNNER-001", "GHA-INJ-001", "GHA-SECRET-001"}
        assert rules == expected, f"Expected {sorted(expected)}, got {sorted(rules)}"

        clean = tmp / "clean"
        (clean / ".github" / "workflows").mkdir(parents=True)
        (clean / ".github" / "workflows" / "ok.yml").write_text(
            "name: ok\n"
            "on:\n"
            "  pull_request:\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  test:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n"
            "      - env:\n"
            "          TITLE: ${{ github.event.pull_request.title }}\n"
            "        run: echo \"$TITLE\"\n",
            encoding="utf-8",
        )
        out_clean = tmp / "clean.json"
        pc = _run([sys.executable, str(AUDIT_WF), "--repo", str(clean), "--out", str(out_clean), "--fail-on", "low"])
        assert pc.returncode == 0 and json.loads(out_clean.read_text(encoding="utf-8"))["finding_count"] == 0
        print("PASS: all 6 GHA rules caught and clean SHA-pinned workflow produced 0 FP")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

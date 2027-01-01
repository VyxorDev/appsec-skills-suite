#!/usr/bin/env python3
"""Eval suite for shared/audit_repo_posture.py and shared/audit_licenses.py."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_POSTURE = REPO_ROOT / "shared" / "audit_repo_posture.py"
AUDIT_LIC = REPO_ROOT / "shared" / "audit_licenses.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-posture-lic-"))
    try:
        # 1. Posture checks (weak repo vs strong repo)
        weak = tmp / "weak"
        weak.mkdir()
        (weak / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (weak / "package.json").write_text('{"name":"w","license":"AGPL-3.0-only"}\n', encoding="utf-8")
        w_out = tmp / "weak_posture.json"
        pw = _run([sys.executable, str(AUDIT_POSTURE), "--repo", str(weak), "--out", str(w_out), "--min-score", "80"])
        assert pw.returncode == 2
        w_data = json.loads(w_out.read_text(encoding="utf-8"))
        assert w_data["score"] < 80

        strong = tmp / "strong"
        (strong / ".github" / "workflows").mkdir(parents=True)
        (strong / "SECURITY.md").write_text("# Security\nReport vulnerabilities to security@example.com with details.\n", encoding="utf-8")
        (strong / "LICENSE").write_text("Permission is hereby granted, free of charge, to any person obtaining a copy of this software.\n", encoding="utf-8")
        (strong / "CODEOWNERS").write_text(".github/ @sec-team\nAGENTS.md @sec-team\n", encoding="utf-8")
        (strong / "package.json").write_text('{"name":"s","license":"MIT"}\n', encoding="utf-8")
        (strong / "package-lock.json").write_text("{}\n", encoding="utf-8")
        (strong / ".github" / "workflows" / "ci.yml").write_text(
            "name: ci\non: push\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n",
            encoding="utf-8",
        )
        s_out = tmp / "strong_posture.json"
        ps = _run([sys.executable, str(AUDIT_POSTURE), "--repo", str(strong), "--out", str(s_out), "--min-score", "100"])
        assert ps.returncode == 0, json.loads(s_out.read_text(encoding="utf-8"))
        print("PASS: repo posture scored weak repo < 80 and strong repo 100/100")

        # 2. License checks (deny policy + MIT clean)
        l_out = tmp / "weak_lic.json"
        pl = _run([sys.executable, str(AUDIT_LIC), "--repo", str(weak), "--deny", "AGPL-3.0-only", "--out", str(l_out), "--fail-on", "high"])
        assert pl.returncode == 2
        l_rules = {f["rule_id"] for f in json.loads(l_out.read_text(encoding="utf-8"))["findings"]}
        assert "LIC-DENY-001" in l_rules and "LIC-UNKNOWN-001" in l_rules

        sl_out = tmp / "strong_lic.json"
        psl = _run([sys.executable, str(AUDIT_LIC), "--repo", str(strong), "--deny", "AGPL-3.0-only", "--out", str(sl_out), "--fail-on", "low"])
        assert psl.returncode == 0 and json.loads(sl_out.read_text(encoding="utf-8"))["finding_count"] == 0
        print("PASS: license scanner caught denied AGPL-3.0-only and missing LICENSE; clean MIT repo passed 0 findings")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

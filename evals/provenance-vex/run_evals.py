#!/usr/bin/env python3
"""Eval suite for shared/generate_provenance.py (SLSA v1.0 in-toto + CycloneDX 1.7 VEX)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GEN_PROV = REPO_ROOT / "shared" / "generate_provenance.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-prov-vex-"))
    try:
        artifact = tmp / "release.tar.gz"
        artifact.write_bytes(b"deterministic artifact bytes")
        prov_out = tmp / "prov.intoto.json"
        p1 = _run(
            [
                sys.executable,
                str(GEN_PROV),
                "provenance",
                "--artifact",
                str(artifact),
                "--out",
                str(prov_out),
                "--builder-id",
                "https://github.com/actions/runner",
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
                "--repo-uri",
                "https://github.com/VyxorDev/appsec-skills-suite",
            ]
        )
        assert p1.returncode == 0, p1.stderr
        stmt = json.loads(prov_out.read_text(encoding="utf-8"))
        assert stmt["_type"] == "https://in-toto.io/Statement/v1"
        assert stmt["predicateType"] == "https://slsa.dev/provenance/v1"
        assert len(stmt["subject"]) == 1 and len(stmt["subject"][0]["digest"]["sha256"]) == 64

        scan_in = tmp / "scan.json"
        scan_in.write_text(
            json.dumps(
                {
                    "suppressed": [
                        {"rule_id": "WEB-SQL-001", "file": "src/a.py", "line": 10, "suppression_type": "inline", "reason": "parameterized wrapper"},
                        {"rule_id": "WEB-CMD-001", "file": "src/b.py", "line": 20, "suppression_type": "baseline", "reason": "legacy tracked"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        vex1 = tmp / "vex1.cdx.json"
        vex2 = tmp / "vex2.cdx.json"
        assert _run([sys.executable, str(GEN_PROV), "vex", "--scan-json", str(scan_in), "--out", str(vex1), "--product-name", "demo", "--deterministic"]).returncode == 0
        assert _run([sys.executable, str(GEN_PROV), "vex", "--scan-json", str(scan_in), "--out", str(vex2), "--product-name", "demo", "--deterministic"]).returncode == 0
        v1 = json.loads(vex1.read_text(encoding="utf-8"))
        v2 = json.loads(vex2.read_text(encoding="utf-8"))
        assert v1["bomFormat"] == "CycloneDX" and v1["specVersion"] == "1.7"
        assert v1["serialNumber"] == v2["serialNumber"]
        assert v1["vulnerabilities"][0]["analysis"]["state"] == "not_affected"
        assert v1["vulnerabilities"][1]["analysis"]["state"] == "in_triage"
        print("PASS: SLSA v1.0 in-toto provenance and deterministic CycloneDX 1.7 VEX verified")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

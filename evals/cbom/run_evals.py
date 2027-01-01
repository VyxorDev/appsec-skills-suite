#!/usr/bin/env python3
"""Eval suite for shared/generate_cbom.py (CycloneDX 1.7 CBOM + PQC readiness)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GEN_CBOM = REPO_ROOT / "shared" / "generate_cbom.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-cbom-"))
    try:
        repo_dir = tmp / "repo"
        repo_dir.mkdir()
        (repo_dir / "crypto_app.py").write_text(
            "import hashlib, ssl\n"
            "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
            "bad_h = hashlib.md5(b'pw')\n"
            "safe_h = hashlib.md5(b'cache', usedforsecurity=False)\n"
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"
            "pqc = 'ML-KEM-768'\n"
            "strong = hashlib.sha512(b'ok')\n",
            encoding="utf-8",
        )
        cbom1 = tmp / "cbom1.cdx.json"
        cbom2 = tmp / "cbom2.cdx.json"
        f_out = tmp / "cbom_findings.json"
        p1 = _run([sys.executable, str(GEN_CBOM), "--repo", str(repo_dir), "--out", str(cbom1), "--findings-out", str(f_out), "--deterministic", "--fail-on", "high"])
        assert p1.returncode == 2, f"Expected exit 2, got {p1.returncode}: {p1.stderr}"
        p2 = _run([sys.executable, str(GEN_CBOM), "--repo", str(repo_dir), "--out", str(cbom2), "--deterministic"])
        assert p2.returncode == 0, p2.stderr

        d1 = json.loads(cbom1.read_text(encoding="utf-8"))
        d2 = json.loads(cbom2.read_text(encoding="utf-8"))
        assert d1["bomFormat"] == "CycloneDX" and d1["specVersion"] == "1.7"
        assert d1["serialNumber"] == d2["serialNumber"], "Deterministic UUID5 mismatch"

        rules = {f["rule_id"] for f in json.loads(f_out.read_text(encoding="utf-8"))["findings"]}
        assert rules == {"CBOM-WEAK-001", "CBOM-BROKEN-001", "CBOM-TLS-001"}, rules

        comp_names = {c["name"] for c in d1["components"]}
        assert {"RSA", "MD5", "TLSv1.0/1.1", "ML-KEM", "SHA-512"} <= comp_names, comp_names
        # usedforsecurity=False should NOT appear as MD5 finding on line 4
        md5_lines = [f["line"] for f in json.loads(f_out.read_text(encoding="utf-8"))["findings"] if f["algorithm"] == "MD5"]
        assert md5_lines == [3], f"Expected only line 3 MD5 finding, got {md5_lines}"
        print("PASS: CycloneDX 1.7 CBOM deterministic UUID5, PQC inventory, weak RSA/MD5/TLS caught, usedforsecurity=False ignored")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

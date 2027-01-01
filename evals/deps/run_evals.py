#!/usr/bin/env python3
"""Eval suite for shared/check_deps.py (offline slopsquat/typosquat/pinning + mocked 404 check)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECK_DEPS = REPO_ROOT / "shared" / "check_deps.py"
sys.path.insert(0, str(REPO_ROOT / "shared"))
import check_deps  # noqa: E402


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-deps-"))
    try:
        # 1. Offline mixed manifests (known slopsquat, typosquat, unpinned, clean pinned)
        (tmp / "requirements.txt").write_text(
            "requests==2.32.3\n"
            "reqeusts==1.0.0\n"
            "gpt-helper==0.1.0\n"
            "git+https://github.com/example/pkg.git\n",
            encoding="utf-8",
        )
        (tmp / "pyproject.toml").write_text(
            '[project]\nname = "demo"\nversion = "0.1.0"\n'
            'dependencies = ["flask==3.0.3", "llm-utils>=0.1"]\n',
            encoding="utf-8",
        )
        (tmp / "package.json").write_text(
            json.dumps(
                {
                    "name": "demo-web",
                    "dependencies": {
                        "express": "4.21.1",
                        "lodahs": "1.0.0",
                        "chalk": "latest",
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        out_json = tmp / "deps.json"
        p = _run([sys.executable, str(CHECK_DEPS), "--repo", str(tmp), "--out", str(out_json), "--fail-on", "high"])
        assert p.returncode == 2, f"Expected exit 2, got {p.returncode}: {p.stderr}"
        data = json.loads(out_json.read_text(encoding="utf-8"))
        findings = data["findings"]
        rule_pkgs = {(f["rule_id"], f["package"]) for f in findings}
        assert ("DEP-TYPO-001", "reqeusts") in rule_pkgs, rule_pkgs
        assert ("DEP-TYPO-001", "lodahs") in rule_pkgs, rule_pkgs
        assert ("DEP-SLOP-001", "gpt-helper") in rule_pkgs, rule_pkgs
        assert ("DEP-SLOP-001", "llm-utils") in rule_pkgs, rule_pkgs
        assert ("DEP-PIN-001", "chalk") in rule_pkgs, rule_pkgs
        assert any(f["rule_id"] == "DEP-PIN-001" and f["package"].startswith("git+https://") for f in findings)
        assert not any(f["package"] in ("requests", "flask", "express") for f in findings), "Clean deps flagged!"
        print("PASS: offline check caught DEP-SLOP-001, DEP-TYPO-001, DEP-PIN-001 with 0 FP on clean deps")

        # 2. Mocked HTTP 404 for --verify-registries (zero live network calls)
        clean_dir = tmp / "mock_404"
        clean_dir.mkdir()
        (clean_dir / "requirements.txt").write_text("definitely-fake-ai-pkg-xyz==0.1.0\n", encoding="utf-8")

        def _fake_urlopen(req, timeout=5.0):  # noqa: ARG001
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", hdrs=None, fp=None)

        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            live_findings, checked = check_deps.scan_dependencies(clean_dir, verify_registries=True)
        assert checked == 1
        assert any(f["rule_id"] == "DEP-NONEXISTENT-001" and f["severity"] == "critical" for f in live_findings), live_findings
        print("PASS: mocked HTTP 404 registry check emitted DEP-NONEXISTENT-001 (critical)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

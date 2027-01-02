#!/usr/bin/env python3
"""Automated evals for shared/validate_finding.py and shared/export_sarif.py."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
EVAL_DIR = Path(__file__).resolve().parent
VALID_FIXTURE = EVAL_DIR / "valid_finding.json"
INVALID_FIXTURE = EVAL_DIR / "invalid_finding.json"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
EXPORTER = REPO_ROOT / "shared" / "export_sarif.py"
CHECK_GATES = REPO_ROOT / "shared" / "check_gates.py"
TMP_DIR = EVAL_DIR / ".tmp"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    try:
        # 1. validate_finding.py accepts valid fixture (exit 0)
        v_ok = _run([sys.executable, str(VALIDATOR), str(VALID_FIXTURE)])
        assert v_ok.returncode == 0, f"Expected exit 0, got {v_ok.returncode}: {v_ok.stdout}{v_ok.stderr}"
        results.append(("PASS", "validate_finding.py accepted valid_finding.json (exit 0)"))

        # 2. validate_finding.py rejects invalid fixture (exit 1)
        v_bad = _run([sys.executable, str(VALIDATOR), str(INVALID_FIXTURE)])
        assert v_bad.returncode == 1, f"Expected exit 1, got {v_bad.returncode}: {v_bad.stdout}{v_bad.stderr}"
        results.append(("PASS", "validate_finding.py rejected invalid_finding.json (exit 1)"))

        # 3. export_sarif.py rejects invalid fixture (exit 1)
        bad_sarif = TMP_DIR / "bad.sarif"
        e_bad = _run([sys.executable, str(EXPORTER), "--input", str(INVALID_FIXTURE), "--output", str(bad_sarif)])
        assert e_bad.returncode == 1 and not bad_sarif.exists()
        results.append(("PASS", "export_sarif.py refused invalid finding input (exit 1)"))

        # 4. export_sarif.py produces valid SARIF 2.1.0 with POSIX URI and severity mapping
        base = json.loads(VALID_FIXTURE.read_text(encoding="utf-8"))
        second = json.loads(json.dumps(base))
        second["id"] = "F-0002"
        second["severity"] = "critical"
        second["target"]["file"] = ".\\src\\win_path\\parser.py"
        second["target"]["line_start"] = 10
        second["target"]["line_end"] = 12
        third = json.loads(json.dumps(base))
        third["id"] = "F-0003"
        third["skill_source"] = "repro-forge"
        third["category"] = "repro"
        third["severity"] = "low"
        third["target"]["line_start"] = None
        third["target"]["line_end"] = None

        multi_in = TMP_DIR / "multi_findings.json"
        out_sarif = TMP_DIR / "report.sarif"
        multi_in.write_text(json.dumps([base, second, third], indent=2) + "\n", encoding="utf-8")

        e_ok = _run([sys.executable, str(EXPORTER), "--input", str(multi_in), "--output", str(out_sarif)])
        assert e_ok.returncode == 0, f"export_sarif failed: {e_ok.stdout}{e_ok.stderr}"
        sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif and "sarif-2.1.0" in sarif["$schema"]

        driver = sarif["runs"][0]["tool"]["driver"]
        assert driver["name"] == "appsec-skills-suite"
        assert driver["version"] == "3.3.0"
        rules = {r["id"]: r for r in driver["rules"]}
        assert len(rules) == 2, f"Expected 2 deduplicated rules, got {list(rules)}"
        assert rules["boundary-breaker/parser-edge-case"]["properties"]["security-severity"] == "9.5"
        assert rules["repro-forge/repro"]["properties"]["security-severity"] == "3.5"

        sarif_results = sarif["runs"][0]["results"]
        assert len(sarif_results) == 3
        for r in sarif_results:
            assert r["ruleId"] in rules
            assert "primaryLocationLineHash" in r["partialFingerprints"]
            assert {"skill_source", "confidence", "status", "scrubbed", "chain_links"} <= set(r["properties"])

        assert sarif_results[0]["level"] == "error"
        assert sarif_results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/win_path/parser.py"
        assert sarif_results[2]["level"] == "note"
        assert "region" not in sarif_results[2]["locations"][0]["physicalLocation"]
        results.append(("PASS", "export_sarif.py produced valid SARIF 2.1.0 with rules, POSIX URIs, and severity scores"))

        # 5. 0-finding clean run in export_sarif.py and check_gates.py
        empty_dir = TMP_DIR / "empty_run"
        empty_dir.mkdir(parents=True, exist_ok=True)
        empty_prims = empty_dir / "primitives.json"
        empty_scrubbed = empty_dir / "findings-scrubbed.json"
        empty_sarif = empty_dir / "report.sarif"
        empty_prims.write_text("[]\n", encoding="utf-8")
        empty_scrubbed.write_text("[]\n", encoding="utf-8")

        e_empty = _run([sys.executable, str(EXPORTER), "--input", str(empty_scrubbed), "--output", str(empty_sarif)])
        assert e_empty.returncode == 0, f"export_sarif empty failed: {e_empty.stdout}{e_empty.stderr}"
        es_data = json.loads(empty_sarif.read_text(encoding="utf-8"))
        assert es_data["version"] == "2.1.0"
        assert es_data["runs"][0]["tool"]["driver"]["rules"] == []
        assert es_data["runs"][0]["results"] == []

        for stage in ("chain", "scrub", "sarif"):
            g = _run([sys.executable, str(CHECK_GATES), "--stage", stage, "--dir", str(empty_dir)])
            assert g.returncode == 0, f"check_gates {stage} failed on 0-finding run: {g.stdout}{g.stderr}"
            assert "0 findings" in g.stdout, f"Expected clean-pass note for {stage}: {g.stdout}"
        results.append(("PASS", "0-finding clean run passed export_sarif.py and check_gates (chain, scrub, sarif)"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())

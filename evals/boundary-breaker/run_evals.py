#!/usr/bin/env python3
"""Automated eval suite for skills/boundary-breaker."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skills" / "boundary-breaker"
HARNESS = SKILL_DIR / "scripts" / "boundary_harness.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
SKILL_VALIDATOR = REPO_ROOT / "shared" / "validate_skill.py"
TMP_DIR = Path(__file__).resolve().parent / ".tmp"

TOY_PARSER_SOURCE = """\
import sys
import time
from pathlib import Path


def parse_file(path_str):
    text = Path(path_str).read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.startswith("key="):
            print("FOUND:" + line.split("=", 1)[1])
            return
    print("NO_KEY")


def normalize_path(raw_path):
    parts = raw_path.split("/")
    print(f"PARTS:{len(parts)}:" + "|".join(parts))


def slow_hang(_arg):
    time.sleep(3.0)
    print("DONE")


if __name__ == "__main__":
    cmd = sys.argv[1]
    arg = sys.argv[2]
    if cmd == "parse-file":
        parse_file(arg)
    elif cmd == "normalize-path":
        normalize_path(arg)
    elif cmd == "slow-hang":
        slow_hang(arg)
"""


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    corpus_dir = TMP_DIR / "corpus"
    hang_corpus = TMP_DIR / "hang_corpus"
    toy_parser = TMP_DIR / "toy_parser.py"
    file_results = TMP_DIR / "file_results.json"
    file_findings = TMP_DIR / "file_findings.json"
    file_findings_filtered = TMP_DIR / "file_findings_filtered.json"
    file_results_filtered = TMP_DIR / "file_results_filtered.json"
    val_results = TMP_DIR / "value_results.json"
    val_findings = TMP_DIR / "value_findings.json"
    hang_results = TMP_DIR / "hang_results.json"
    hang_findings = TMP_DIR / "hang_findings.json"
    known_path = TMP_DIR / "known-findings.json"

    try:
        toy_parser.write_text(TOY_PARSER_SOURCE, encoding="utf-8")

        # 1. Generate corpus cleanly
        gen = _run(
            [
                sys.executable,
                str(HARNESS),
                "generate-corpus",
                "--profile",
                "all",
                "--out",
                str(corpus_dir),
            ]
        )
        assert gen.returncode == 0, f"generate-corpus failed: {gen.stdout}{gen.stderr}"
        assert (corpus_dir / "manifest.json").is_file()
        assert (corpus_dir / "files").is_dir()
        assert (corpus_dir / "path_cases.json").is_file()
        results.append(("PASS", "generate-corpus --profile all produced manifest.json, files/, and path_cases.json"))

        # 2. run-matrix --mode file catches utf8_bom differential_mismatch and invalid_utf8 crash
        fm = _run(
            [
                sys.executable,
                str(HARNESS),
                "run-matrix",
                "--corpus",
                str(corpus_dir),
                "--mode",
                "file",
                "--timeout",
                "5",
                "--repo",
                "acme/cli-tools",
                "--target-file",
                "toy_parser.py",
                "--out",
                str(file_results),
                "--emit-findings",
                str(file_findings),
                "--",
                sys.executable,
                str(toy_parser),
                "parse-file",
                "{file}",
            ]
        )
        assert fm.returncode == 0, f"run-matrix file failed: {fm.stdout}{fm.stderr}"
        fdata = json.loads(file_results.read_text(encoding="utf-8"))
        by_case = {r["case_id"]: r for r in fdata["results"]}
        assert by_case["utf8_clean"]["anomaly_type"] is None, "utf8_clean must have zero anomalies"
        assert by_case["utf8_bom"]["anomaly_type"] == "differential_mismatch"
        assert by_case["invalid_utf8"]["anomaly_type"] == "crash"
        # Confirm repro_command does not leak absolute local temp paths
        repro_cmd = by_case["utf8_bom"]["repro_command"]
        assert str(TMP_DIR) not in repro_cmd and "<corpus>/" in repro_cmd, (
            f"repro_command leaked local temp path: {repro_cmd!r}"
        )
        results.append(("PASS", "run-matrix --mode file detected utf8_bom diff + invalid_utf8 crash with safe repro_command"))

        # 3. run-matrix --mode value catches backslash_sep differential_mismatch
        vm = _run(
            [
                sys.executable,
                str(HARNESS),
                "run-matrix",
                "--corpus",
                str(corpus_dir),
                "--mode",
                "value",
                "--timeout",
                "5",
                "--repo",
                "acme/cli-tools",
                "--target-file",
                "toy_parser.py",
                "--out",
                str(val_results),
                "--emit-findings",
                str(val_findings),
                "--",
                sys.executable,
                str(toy_parser),
                "normalize-path",
                "{value}",
            ]
        )
        assert vm.returncode == 0, f"run-matrix value failed: {vm.stdout}{vm.stderr}"
        vdata = json.loads(val_results.read_text(encoding="utf-8"))
        v_by_case = {r["case_id"]: r for r in vdata["results"]}
        assert v_by_case["posix_baseline"]["anomaly_type"] is None
        assert v_by_case["backslash_sep"]["anomaly_type"] == "differential_mismatch"
        results.append(("PASS", "run-matrix --mode value detected backslash_sep differential_mismatch"))

        # 4. Hang detection (0.5s timeout vs 3s sleep)
        hang_corpus.mkdir(parents=True, exist_ok=True)
        (hang_corpus / "manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": "0.1.0",
                    "profile": "hang-test",
                    "case_count": 1,
                    "cases": [
                        {
                            "case_id": "sleep_timeout",
                            "category": "text",
                            "mode": "value",
                            "value": "hang",
                            "baseline_case_id": None,
                            "expect_clean_handling": True,
                        }
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        hm = _run(
            [
                sys.executable,
                str(HARNESS),
                "run-matrix",
                "--corpus",
                str(hang_corpus),
                "--mode",
                "value",
                "--timeout",
                "0.5",
                "--repo",
                "acme/cli-tools",
                "--target-file",
                "toy_parser.py",
                "--out",
                str(hang_results),
                "--emit-findings",
                str(hang_findings),
                "--",
                sys.executable,
                str(toy_parser),
                "slow-hang",
                "{value}",
            ]
        )
        assert hm.returncode == 0, f"hang test failed: {hm.stdout}{hm.stderr}"
        hdata = json.loads(hang_results.read_text(encoding="utf-8"))
        assert hdata["anomalies"][0]["anomaly_type"] == "hang"
        hval = _run([sys.executable, str(VALIDATOR), str(hang_findings)])
        assert hval.returncode == 0, f"hang findings failed schema validation: {hval.stdout}{hval.stderr}"
        results.append(("PASS", "run-matrix detected deterministic hang (0.5s vs 3s) and emitted valid finding"))

        # 5. known-findings.json suppresses utf8_bom fingerprint
        bom_fp = by_case["utf8_bom"]["fingerprint"]
        known_path.write_text(
            json.dumps({"schema_version": "0.1.0", "known_ids": [], "fingerprints": [bom_fp]}, indent=2) + "\n",
            encoding="utf-8",
        )
        fm_known = _run(
            [
                sys.executable,
                str(HARNESS),
                "run-matrix",
                "--corpus",
                str(corpus_dir),
                "--mode",
                "file",
                "--timeout",
                "5",
                "--repo",
                "acme/cli-tools",
                "--target-file",
                "toy_parser.py",
                "--known",
                str(known_path),
                "--out",
                str(file_results_filtered),
                "--emit-findings",
                str(file_findings_filtered),
                "--",
                sys.executable,
                str(toy_parser),
                "parse-file",
                "{file}",
            ]
        )
        assert fm_known.returncode == 0
        filtered_data = json.loads(file_results_filtered.read_text(encoding="utf-8"))
        assert "utf8_bom" not in {a["case_id"] for a in filtered_data["anomalies"]}
        assert filtered_data["suppressed_count"] == 1
        results.append(("PASS", "known-findings.json suppressed utf8_bom fingerprint from anomalies"))

        # 6. Emitted findings pass schema validator
        val_proc = _run([sys.executable, str(VALIDATOR), str(file_findings)])
        assert val_proc.returncode == 0, f"validate_finding.py failed: {val_proc.stdout}{val_proc.stderr}"
        val_proc2 = _run([sys.executable, str(VALIDATOR), str(val_findings)])
        assert val_proc2.returncode == 0, f"validate_finding.py failed (value): {val_proc2.stdout}{val_proc2.stderr}"
        results.append(("PASS", "Emitted file/value findings pass validate_finding.py (exit 0)"))

        # 7. AAIF SKILL.md validation
        sv = _run([sys.executable, str(SKILL_VALIDATOR), str(SKILL_DIR)])
        assert sv.returncode == 0, f"validate_skill failed: {sv.stdout}{sv.stderr}"
        results.append(("PASS", "SKILL.md passed AAIF validation"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())

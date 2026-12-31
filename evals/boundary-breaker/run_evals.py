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
SKILL_MD = SKILL_DIR / "SKILL.md"
HARNESS = SKILL_DIR / "scripts" / "boundary_harness.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
TMP_DIR = Path(__file__).resolve().parent / ".tmp"

TOY_PARSER_SOURCE = """\
import sys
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


if __name__ == "__main__":
    cmd = sys.argv[1]
    arg = sys.argv[2]
    if cmd == "parse-file":
        parse_file(arg)
    elif cmd == "normalize-path":
        normalize_path(arg)
"""


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def _check_frontmatter(skill_md: Path) -> int:
    lines = skill_md.read_text(encoding="utf-8").splitlines()
    assert len(lines) < 200, f"SKILL.md has {len(lines)} lines (must be < 200)"
    assert lines and lines[0].strip() == "---", "Missing opening frontmatter delimiter"
    try:
        end_idx = lines.index("---", 1)
    except ValueError as exc:
        raise AssertionError("Missing closing frontmatter delimiter") from exc

    fm_keys: dict[str, str] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        assert ":" in stripped, f"Malformed frontmatter line: {line!r}"
        key, val = stripped.split(":", 1)
        fm_keys[key.strip()] = val.strip()

    assert fm_keys.get("name") == "boundary-breaker", f"Unexpected name: {fm_keys.get('name')!r}"
    assert fm_keys.get("description"), "Frontmatter description must be non-empty"
    return len(lines)


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    corpus_dir = TMP_DIR / "corpus"
    toy_parser = TMP_DIR / "toy_parser.py"
    file_results = TMP_DIR / "file_results.json"
    file_findings = TMP_DIR / "file_findings.json"
    file_findings_filtered = TMP_DIR / "file_findings_filtered.json"
    file_results_filtered = TMP_DIR / "file_results_filtered.json"
    val_results = TMP_DIR / "value_results.json"
    val_findings = TMP_DIR / "value_findings.json"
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
        assert by_case["utf8_bom"]["anomaly_type"] == "differential_mismatch", (
            f"Expected utf8_bom differential_mismatch, got {by_case['utf8_bom']}"
        )
        assert by_case["invalid_utf8"]["anomaly_type"] == "crash", (
            f"Expected invalid_utf8 crash, got {by_case['invalid_utf8']}"
        )
        results.append(("PASS", "run-matrix --mode file detected utf8_bom differential_mismatch and invalid_utf8 crash"))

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
        assert v_by_case["backslash_sep"]["anomaly_type"] == "differential_mismatch", (
            f"Expected backslash_sep differential_mismatch, got {v_by_case['backslash_sep']}"
        )
        results.append(("PASS", "run-matrix --mode value detected backslash_sep differential_mismatch"))

        # 4. known-findings.json suppresses utf8_bom fingerprint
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
        assert fm_known.returncode == 0, f"filtered run-matrix failed: {fm_known.stdout}{fm_known.stderr}"
        filtered_data = json.loads(file_results_filtered.read_text(encoding="utf-8"))
        filtered_ids = {a["case_id"] for a in filtered_data["anomalies"]}
        assert "utf8_bom" not in filtered_ids, "utf8_bom was not suppressed"
        assert filtered_data["suppressed_count"] == 1
        results.append(("PASS", "known-findings.json suppressed utf8_bom fingerprint from anomalies"))

        # 5. Emitted findings pass schema validator
        val_proc = _run([sys.executable, str(VALIDATOR), str(file_findings)])
        assert val_proc.returncode == 0, f"validate_finding.py failed: {val_proc.stdout}{val_proc.stderr}"
        val_proc2 = _run([sys.executable, str(VALIDATOR), str(val_findings)])
        assert val_proc2.returncode == 0, f"validate_finding.py failed (value): {val_proc2.stdout}{val_proc2.stderr}"
        emitted = json.loads(file_findings.read_text(encoding="utf-8"))
        for rec in emitted:
            assert rec["skill_source"] == "boundary-breaker"
            assert rec["category"] == "parser-edge-case"
            assert rec["status"] == "lead"
            assert rec["scrubbed"] is False
        results.append(("PASS", "Emitted findings pass validate_finding.py (exit 0) with exact metadata"))

        # 6. SKILL.md frontmatter and line limit
        line_count = _check_frontmatter(SKILL_MD)
        results.append(("PASS", f"SKILL.md valid frontmatter (name, description) and {line_count} lines (< 200)"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())

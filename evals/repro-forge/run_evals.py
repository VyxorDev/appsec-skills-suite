#!/usr/bin/env python3
"""Automated eval suite for skills/repro-forge."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skills" / "repro-forge"
SKILL_MD = SKILL_DIR / "SKILL.md"
SCRUB = SKILL_DIR / "scripts" / "scrub.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
EVAL_DIR = Path(__file__).resolve().parent
DIRTY_LOG = EVAL_DIR / "dirty_log.txt"
DIRTY_FINDINGS = EVAL_DIR / "dirty_findings.json"
TMP_DIR = EVAL_DIR / ".tmp"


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

    assert fm_keys.get("name") == "repro-forge", f"Unexpected name: {fm_keys.get('name')!r}"
    assert fm_keys.get("description"), "Frontmatter description must be non-empty"
    return len(lines)


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    clean_log = TMP_DIR / "clean_log.txt"
    clean_findings = TMP_DIR / "clean_findings.json"
    single_dirty = TMP_DIR / "single_dirty.json"
    single_clean = TMP_DIR / "single_clean.json"

    try:
        # 1. --check fails on both dirty fixtures and reports leak categories
        chk_log = _run([sys.executable, str(SCRUB), "--check", str(DIRTY_LOG)])
        assert chk_log.returncode == 1, f"Expected exit 1 on dirty_log.txt, got {chk_log.returncode}"
        for expected_cat in (
            "windows_user_path_backslash",
            "windows_file_uri",
            "posix_user_path",
            "github_token",
            "aws_access_key",
            "jwt_token",
            "bearer_token",
            "email",
        ):
            assert expected_cat in chk_log.stdout, f"Missing category {expected_cat!r} in:\n{chk_log.stdout}"

        chk_json = _run([sys.executable, str(SCRUB), "--check", "--json", str(DIRTY_FINDINGS)])
        assert chk_json.returncode == 1, f"Expected exit 1 on dirty_findings.json, got {chk_json.returncode}"
        assert "windows_user_path_backslash" in chk_json.stdout
        assert "posix_user_path" in chk_json.stdout
        assert "github_token" in chk_json.stdout
        results.append(("PASS", "scrub.py --check failed (exit 1) on dirty_log.txt and dirty_findings.json with leak categories"))

        # 2. Scrub both fixtures into .tmp/
        sc_log = _run([sys.executable, str(SCRUB), str(DIRTY_LOG), "--output", str(clean_log)])
        assert sc_log.returncode == 0, f"scrub dirty_log failed: {sc_log.stderr}"
        sc_json = _run([sys.executable, str(SCRUB), "--json", str(DIRTY_FINDINGS), "--output", str(clean_findings)])
        assert sc_json.returncode == 0, f"scrub dirty_findings failed: {sc_json.stderr}"
        results.append(("PASS", "scrub.py scrubbed dirty_log.txt and dirty_findings.json cleanly"))

        # 3. --check passes on both scrubbed outputs and confirms raw values removed
        chk_clean_log = _run([sys.executable, str(SCRUB), "--check", str(clean_log)])
        assert chk_clean_log.returncode == 0, f"clean_log still leaked:\n{chk_clean_log.stdout}"
        clean_log_text = clean_log.read_text(encoding="utf-8")
        for forbidden in ("alice", "bob", "ghp_FAKE", "AKIAIOSFODNN7EXAMPLE", "eyJhbGciOi", "fake-bearer-token"):
            assert forbidden not in clean_log_text, f"Secret/path fragment {forbidden!r} remained in clean_log"

        chk_clean_json = _run([sys.executable, str(SCRUB), "--check", "--json", str(clean_findings)])
        assert chk_clean_json.returncode == 0, f"clean_findings still leaked:\n{chk_clean_json.stdout}"
        clean_json_text = clean_findings.read_text(encoding="utf-8")
        for forbidden in ("Users\\\\alice", "Users/alice", "Users/bob", "ghp_FAKE", "bob@example.test"):
            assert forbidden not in clean_json_text, f"Secret/path fragment {forbidden!r} remained in clean_findings"
        results.append(("PASS", "scrub.py --check passed (exit 0) on both scrubbed outputs with zero leaks"))

        # 4. Schema validator passes on scrubbed array and every item has scrubbed: true
        val_arr = _run([sys.executable, str(VALIDATOR), str(clean_findings)])
        assert val_arr.returncode == 0, f"validate_finding.py failed: {val_arr.stdout}{val_arr.stderr}"
        scrubbed_arr = json.loads(clean_json_text)
        assert len(scrubbed_arr) == 2
        assert all(item["scrubbed"] is True for item in scrubbed_arr), "Not all items marked scrubbed: true"
        results.append(("PASS", "Scrubbed array passed validate_finding.py (exit 0) with scrubbed=true"))

        # 5. Single finding object mode works and passes validate_finding.py
        dirty_items = json.loads(DIRTY_FINDINGS.read_text(encoding="utf-8"))
        single_dirty.write_text(json.dumps(dirty_items[0], indent=2) + "\n", encoding="utf-8")
        sc_single = _run([sys.executable, str(SCRUB), "--json", str(single_dirty), "--output", str(single_clean)])
        assert sc_single.returncode == 0, f"single scrub failed: {sc_single.stderr}"
        chk_single = _run([sys.executable, str(SCRUB), "--check", "--json", str(single_clean)])
        assert chk_single.returncode == 0, f"single clean check failed: {chk_single.stdout}"
        val_single = _run([sys.executable, str(VALIDATOR), str(single_clean)])
        assert val_single.returncode == 0, f"single validate failed: {val_single.stdout}{val_single.stderr}"
        single_obj = json.loads(single_clean.read_text(encoding="utf-8"))
        assert single_obj["scrubbed"] is True
        results.append(("PASS", "Single finding object scrubbed, passed --check, and passed validate_finding.py"))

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

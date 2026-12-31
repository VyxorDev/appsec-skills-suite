#!/usr/bin/env python3
"""Automated eval suite for skills/patch-variant-hunter."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skills" / "patch-variant-hunter"
SKILL_MD = SKILL_DIR / "SKILL.md"
HELPER = SKILL_DIR / "scripts" / "variant_helper.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
TMP_DIR = Path(__file__).resolve().parent / ".tmp"


def _chmod_and_retry(func: Callable[..., Any], target: str) -> None:
    os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
    func(target)


def _rmtree_safe(path: Path) -> None:
    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        def _onexc(func: Callable[..., Any], target: str, _exc: BaseException) -> None:
            _chmod_and_retry(func, target)

        shutil.rmtree(path, onexc=_onexc)
    else:
        def _onerror(func: Callable[..., Any], target: str, _exc_info: Any) -> None:
            _chmod_and_retry(func, target)

        shutil.rmtree(path, onerror=_onerror)


def _run(cmd: list[str], cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=False)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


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

    assert fm_keys.get("name") == "patch-variant-hunter", f"Unexpected name: {fm_keys.get('name')!r}"
    assert fm_keys.get("description"), "Frontmatter description must be non-empty"
    return len(lines)


def _build_synthetic_repo(target: Path) -> str:
    target.mkdir(parents=True, exist_ok=True)

    _write(
        target / "src" / "export_csv.py",
        "def export_csv(user_path):\n    return load_report_file(user_path)\n",
    )
    _write(
        target / "src" / "export_json.py",
        "def export_json(user_path):\n    return load_report_file(user_path)\n",
    )
    _write(
        target / "src" / "export_xml.py",
        "def export_xml(user_path):\n    return load_report_file(user_path)\n",
    )
    _write(
        target / "tests" / "test_export.py",
        "def test_export(user_path):\n    return load_report_file(user_path)\n",
    )

    assert _run(["git", "init", "-b", "main"], cwd=target).returncode == 0
    assert _run(["git", "config", "user.name", "eval-bot"], cwd=target).returncode == 0
    assert _run(["git", "config", "user.email", "eval-bot@example.invalid"], cwd=target).returncode == 0
    assert _run(["git", "add", "."], cwd=target).returncode == 0
    assert _run(["git", "commit", "-m", "feat: add initial report exporters"], cwd=target).returncode == 0

    # Commit 2: patch ONLY export_csv.py
    _write(
        target / "src" / "export_csv.py",
        (
            "def export_csv(user_path):\n"
            "    validate_safe_path(user_path)\n"
            "    return load_report_file(user_path)\n"
        ),
    )
    assert _run(["git", "add", "src/export_csv.py"], cwd=target).returncode == 0
    fix = _run(["git", "commit", "-m", "fix: validate path in csv export"], cwd=target)
    assert fix.returncode == 0, f"fix commit failed: {fix.stderr}"

    rev = _run(["git", "rev-parse", "HEAD"], cwd=target)
    assert rev.returncode == 0
    return rev.stdout.strip()


def main() -> int:
    results: list[tuple[str, str]] = []
    _rmtree_safe(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    sample_app = TMP_DIR / "sample_app"
    patch_out = TMP_DIR / "patch-context.json"
    candidates_out = TMP_DIR / "candidates.json"
    findings_out = TMP_DIR / "leads-variants.json"
    known_path = TMP_DIR / "known-findings.json"
    filtered_out = TMP_DIR / "candidates-filtered.json"

    try:
        fix_commit = _build_synthetic_repo(sample_app)

        # 1. extract-patch on HEAD
        ext = _run(
            [
                sys.executable,
                str(HELPER),
                "extract-patch",
                "--repo",
                str(sample_app),
                "--commit",
                "HEAD",
                "--out",
                str(patch_out),
            ]
        )
        assert ext.returncode == 0, f"extract-patch failed: {ext.stdout}{ext.stderr}"
        patch_data = json.loads(patch_out.read_text(encoding="utf-8"))
        assert patch_data["commit"] == fix_commit
        assert patch_data["changed_files"] == ["src/export_csv.py"]
        added = [
            line
            for f in patch_data["files"]
            for h in f["hunks"]
            for line in h["added_lines"]
        ]
        assert any("validate_safe_path" in line for line in added), f"Missing guard in added lines: {added}"
        results.append(("PASS", "extract-patch captured Commit 2 hash, src/export_csv.py, and validate_safe_path"))

        # 2. scan-siblings finds export_json.py and export_xml.py, skips export_csv.py and tests/
        scan = _run(
            [
                sys.executable,
                str(HELPER),
                "scan-siblings",
                "--repo",
                str(sample_app),
                "--pattern",
                "load_report_file",
                "--exclude-guard",
                "validate_safe_path",
                "--patch-commit",
                fix_commit,
                "--out",
                str(candidates_out),
                "--emit-findings",
                str(findings_out),
            ]
        )
        assert scan.returncode == 0, f"scan-siblings failed: {scan.stdout}{scan.stderr}"
        scan_data = json.loads(candidates_out.read_text(encoding="utf-8"))
        flagged_files = sorted(c["file"] for c in scan_data["candidates"])
        assert flagged_files == ["src/export_json.py", "src/export_xml.py"], (
            f"Unexpected flagged files: {flagged_files}"
        )
        results.append(("PASS", "scan-siblings flagged export_json.py + export_xml.py and excluded patched/test files"))

        # 3. known-findings.json suppresses export_xml.py
        xml_fp = next(c["fingerprint"] for c in scan_data["candidates"] if c["file"] == "src/export_xml.py")
        known_path.write_text(
            json.dumps({"schema_version": "0.1.0", "known_ids": [], "fingerprints": [xml_fp]}, indent=2) + "\n",
            encoding="utf-8",
        )
        scan_known = _run(
            [
                sys.executable,
                str(HELPER),
                "scan-siblings",
                "--repo",
                str(sample_app),
                "--pattern",
                "load_report_file",
                "--exclude-guard",
                "validate_safe_path",
                "--known",
                str(known_path),
                "--patch-commit",
                fix_commit,
                "--out",
                str(filtered_out),
            ]
        )
        assert scan_known.returncode == 0, f"filtered scan failed: {scan_known.stdout}{scan_known.stderr}"
        filtered_data = json.loads(filtered_out.read_text(encoding="utf-8"))
        filtered_files = [c["file"] for c in filtered_data["candidates"]]
        assert filtered_files == ["src/export_json.py"], f"Expected only export_json.py, got {filtered_files}"
        assert filtered_data["suppressed_count"] == 1
        results.append(("PASS", "known-findings.json suppressed export_xml.py leaving only export_json.py"))

        # 4. Emitted findings pass schema validator and match required fields
        val = _run([sys.executable, str(VALIDATOR), str(findings_out)])
        assert val.returncode == 0, f"validate_finding.py failed: {val.stdout}{val.stderr}"
        findings = json.loads(findings_out.read_text(encoding="utf-8"))
        assert len(findings) == 2
        for rec in findings:
            assert rec["skill_source"] == "patch-variant-hunter"
            assert rec["category"] == "variant-bug"
            assert rec["status"] == "lead"
            assert rec["scrubbed"] is False
            assert rec["evidence"]["patch_reference"] == fix_commit
        results.append(("PASS", "Emitted findings pass validate_finding.py (exit 0) with exact metadata"))

        # 5. SKILL.md frontmatter and line limit
        line_count = _check_frontmatter(SKILL_MD)
        results.append(("PASS", f"SKILL.md valid frontmatter (name, description) and {line_count} lines (< 200)"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        _rmtree_safe(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())

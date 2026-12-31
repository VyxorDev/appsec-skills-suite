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
HELPER = SKILL_DIR / "scripts" / "variant_helper.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
SKILL_VALIDATOR = REPO_ROOT / "shared" / "validate_skill.py"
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
    # Decoy file: mentions load_report_file ONLY in comment, docstring, and string literal
    _write(
        target / "src" / "decoy_notes.py",
        (
            '"""Previously called load_report_file(user_path) before migration."""\n'
            "# TODO: ensure load_report_file is deprecated\n"
            'HELP_TEXT = "Callers should migrate off load_report_file()"\n'
            "def show_help():\n"
            "    return HELP_TEXT\n"
        ),
    )
    # Guarded via decorator in AST mode
    _write(
        target / "src" / "export_decorated.py",
        (
            "@validate_safe_path\n"
            "def export_decorated(user_path):\n"
            "    return load_report_file(user_path)\n"
        ),
    )
    # Post-sink guard must NOT suppress the earlier sink call in AST mode
    _write(
        target / "src" / "export_post_guard.py",
        (
            "def export_post_guard(user_path):\n"
            "    data = load_report_file(user_path)\n"
            "    validate_safe_path(user_path)\n"
            "    return data\n"
        ),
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
    ast_out = TMP_DIR / "candidates-ast.json"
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

        # 2. regex scan-siblings still works (flags decoy comments/strings too, proving why AST mode matters)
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
            ]
        )
        assert scan.returncode == 0, f"scan-siblings failed: {scan.stdout}{scan.stderr}"
        scan_data = json.loads(candidates_out.read_text(encoding="utf-8"))
        flagged_regex = sorted({c["file"] for c in scan_data["candidates"]})
        assert "src/export_json.py" in flagged_regex and "src/export_xml.py" in flagged_regex
        assert "src/export_csv.py" not in flagged_regex and "tests/test_export.py" not in flagged_regex
        results.append(("PASS", "regex scan-siblings flagged unpatched siblings and excluded patched/test files"))

        # 3. --ast-python ignores decoy comments/docstrings/strings and respects call/decorator guards
        ast_scan = _run(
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
                "--ast-python",
                "--patch-commit",
                fix_commit,
                "--out",
                str(ast_out),
                "--emit-findings",
                str(findings_out),
            ]
        )
        assert ast_scan.returncode == 0, f"AST scan failed: {ast_scan.stdout}{ast_scan.stderr}"
        ast_data = json.loads(ast_out.read_text(encoding="utf-8"))
        flagged_ast = sorted(c["file"] for c in ast_data["candidates"])
        assert flagged_ast == ["src/export_json.py", "src/export_post_guard.py", "src/export_xml.py"], (
            f"Expected exact AST matches incl. post-sink guard and excl. decoy/decorator, got {flagged_ast}"
        )
        results.append(("PASS", "--ast-python caught unpatched + post-sink-guard siblings and ignored decoy/decorator"))

        # 4. known-findings.json suppresses export_xml.py
        xml_fp = next(c["fingerprint"] for c in ast_data["candidates"] if c["file"] == "src/export_xml.py")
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
                "--ast-python",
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
        filtered_files = sorted(c["file"] for c in filtered_data["candidates"])
        assert filtered_files == ["src/export_json.py", "src/export_post_guard.py"], (
            f"Expected export_json.py + export_post_guard.py, got {filtered_files}"
        )
        assert filtered_data["suppressed_count"] == 1
        results.append(("PASS", "known-findings.json suppressed export_xml.py leaving only export_json.py + export_post_guard.py"))

        # 5. Emitted findings pass schema validator and match required fields
        val = _run([sys.executable, str(VALIDATOR), str(findings_out)])
        assert val.returncode == 0, f"validate_finding.py failed: {val.stdout}{val.stderr}"
        findings = json.loads(findings_out.read_text(encoding="utf-8"))
        assert len(findings) == 3
        for rec in findings:
            assert rec["skill_source"] == "patch-variant-hunter"
            assert rec["category"] == "variant-bug"
            assert rec["status"] == "lead"
            assert rec["scrubbed"] is False
            assert rec["evidence"]["patch_reference"] == fix_commit
        results.append(("PASS", "Emitted findings pass validate_finding.py (exit 0) with exact metadata"))

        # 6. AAIF SKILL.md validation
        sv = _run([sys.executable, str(SKILL_VALIDATOR), str(SKILL_DIR)])
        assert sv.returncode == 0, f"validate_skill failed: {sv.stdout}{sv.stderr}"
        results.append(("PASS", "SKILL.md passed AAIF validation"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        _rmtree_safe(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())

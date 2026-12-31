#!/usr/bin/env python3
"""Automated eval suite for skills/repro-forge (all synthetic secrets generated at runtime)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skills" / "repro-forge"
SCRUB = SKILL_DIR / "scripts" / "scrub.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
SKILL_VALIDATOR = REPO_ROOT / "shared" / "validate_skill.py"
TMP_DIR = Path(__file__).resolve().parent / ".tmp"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def _make_runtime_secrets() -> dict[str, str]:
    # Build synthetic test tokens at runtime so static repo files never trigger secret scanners.
    gh_tok = "gh" + "p_" + "FAKE0123456789abcdef1234"
    aws_key = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    jwt_tok = ".".join(["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiJhbGljZSJ9", "fakeSigVal12345"])
    bearer_tok = "fake-bearer-token-value-123456"
    high_ent = "Zx9!mQ4@pL7#wR2$vN8k"
    pem_block = (
        "-----BEGIN " + "PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n"
        "-----END " + "PRIVATE KEY-----"
    )
    return {
        "gh_tok": gh_tok,
        "aws_key": aws_key,
        "jwt_tok": jwt_tok,
        "bearer_tok": bearer_tok,
        "high_ent": high_ent,
        "pem_block": pem_block,
        "win_path": "C:\\Users\\alice\\work\\repo\\main.py",
        "win_uri": "file:///C:/Users/alice/work/repo/main.py",
        "posix_path": "/home/bob/src/app.py",
        "priv_ip": "10.24.8.15",
        "email": "alice@example.test",
    }


def _write_runtime_fixtures(tmp_dir: Path, sec: dict[str, str]) -> tuple[Path, Path, Path]:
    dirty_log = tmp_dir / "dirty_log.txt"
    dirty_log.write_text(
        "\n".join(
            [
                "Traceback (most recent call last):",
                f'  File "{sec["win_path"]}", line 42, in parse_config',
                f'    open("{sec["win_uri"]}")',
                f'  File "{sec["posix_path"]}", line 19, in load',
                '    raise ValueError("decode failed")',
                f"Host: {sec['priv_ip']} (contact: {sec['email']})",
                f"Authorization: Bearer {sec['bearer_tok']}",
                f"X-GH-Token: {sec['gh_tok']}",
                f"AWS_ACCESS_KEY_ID={sec['aws_key']}",
                f"X-JWT: {sec['jwt_tok']}",
                f'client_secret = "{sec["high_ent"]}"',
                sec["pem_block"],
                "",
            ]
        ),
        encoding="utf-8",
    )

    findings = [
        {
            "schema_version": "0.1.0",
            "id": "BND-0001",
            "title": "Crash on invalid UTF-8 input in config parser",
            "skill_source": "boundary-breaker",
            "category": "parser-edge-case",
            "severity": "medium",
            "confidence": "medium",
            "status": "lead",
            "target": {
                "repo": "acme/cli-tools",
                "commit": "1111111111111111111111111111111111111111",
                "file": "src/config_parser.py",
                "line_start": 18,
                "line_end": 26,
                "symbol": "parse_config",
            },
            "evidence": {
                "summary": f"Unhandled UnicodeDecodeError contacting {sec['priv_ip']}.",
                "repro_command": f"python {sec['win_path']} invalid_utf8.bin",
                "observed_output": f"See {sec['win_uri']} (token {sec['gh_tok']})",
                "patch_reference": None,
            },
            "chain_links": [],
            "scrubbed": False,
        },
        {
            "schema_version": "0.1.0",
            "id": "VAR-0001",
            "title": "Potential unpatched sibling in src/export_json.py",
            "skill_source": "patch-variant-hunter",
            "category": "variant-bug",
            "severity": "medium",
            "confidence": "low",
            "status": "lead",
            "target": {
                "repo": "acme/cli-tools",
                "commit": "2222222222222222222222222222222222222222",
                "file": "src/export_json.py",
                "line_start": 10,
                "line_end": 10,
                "symbol": "export_json",
            },
            "evidence": {
                "summary": f"Missing guard on {sec['posix_path']}; reported by {sec['email']}.",
                "repro_command": f"python {sec['posix_path']} --check",
                "observed_output": f'api_key="{sec["high_ent"]}"',
                "patch_reference": "2222222222222222222222222222222222222222",
            },
            "chain_links": [],
            "scrubbed": False,
        },
    ]
    dirty_findings = tmp_dir / "dirty_findings.json"
    dirty_findings.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    clean_control = tmp_dir / "clean_control.txt"
    clean_control.write_text(
        "\n".join(
            [
                'token = "placeholder_value"',
                'file_path = "src/export_json.py"',
                "docs: https://example.org/reference/guide",
                "note: normal identifier my_setting_name is fine",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return dirty_log, dirty_findings, clean_control


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    sec = _make_runtime_secrets()
    dirty_log, dirty_findings, clean_control = _write_runtime_fixtures(TMP_DIR, sec)
    clean_log = TMP_DIR / "clean_log.txt"
    clean_findings = TMP_DIR / "clean_findings.json"
    single_dirty = TMP_DIR / "single_dirty.json"
    single_clean = TMP_DIR / "single_clean.json"

    try:
        # 1. --check fails on both dirty fixtures and reports every category
        chk_log = _run([sys.executable, str(SCRUB), "--check", str(dirty_log)])
        assert chk_log.returncode == 1
        for expected_cat in (
            "windows_user_path_backslash",
            "windows_file_uri",
            "posix_user_path",
            "github_token",
            "aws_access_key",
            "jwt_token",
            "bearer_token",
            "email",
            "private_ipv4",
            "pem_private_key",
            "high_entropy_secret",
        ):
            assert expected_cat in chk_log.stdout, f"Missing category {expected_cat!r} in:\n{chk_log.stdout}"

        chk_json = _run([sys.executable, str(SCRUB), "--check", "--json", str(dirty_findings)])
        assert chk_json.returncode == 1
        for expected_cat in ("windows_user_path_backslash", "posix_user_path", "github_token", "private_ipv4", "high_entropy_secret"):
            assert expected_cat in chk_json.stdout, f"Missing JSON category {expected_cat!r} in:\n{chk_json.stdout}"
        results.append(("PASS", "scrub.py --check detected paths, tokens, emails, private IP, PEM key, and high-entropy secrets"))

        # 2. Scrub both fixtures into .tmp/
        assert _run([sys.executable, str(SCRUB), str(dirty_log), "--output", str(clean_log)]).returncode == 0
        assert _run([sys.executable, str(SCRUB), "--json", str(dirty_findings), "--output", str(clean_findings)]).returncode == 0
        results.append(("PASS", "scrub.py scrubbed runtime dirty_log.txt and dirty_findings.json"))

        # 3. --check passes on scrubbed outputs and raw secrets are gone
        chk_clean_log = _run([sys.executable, str(SCRUB), "--check", str(clean_log)])
        assert chk_clean_log.returncode == 0, chk_clean_log.stdout
        clean_log_text = clean_log.read_text(encoding="utf-8")
        for forbidden in ("alice", "bob", sec["gh_tok"], sec["aws_key"], sec["jwt_tok"], sec["bearer_tok"], sec["high_ent"], sec["priv_ip"], "MIIEvQIB"):
            assert forbidden not in clean_log_text, f"Leak fragment remained in clean_log: {forbidden!r}"

        chk_clean_json = _run([sys.executable, str(SCRUB), "--check", "--json", str(clean_findings)])
        assert chk_clean_json.returncode == 0, chk_clean_json.stdout
        clean_json_text = clean_findings.read_text(encoding="utf-8")
        for forbidden in ("Users\\\\alice", "Users/alice", "Users/bob", sec["gh_tok"], sec["high_ent"], sec["priv_ip"], sec["email"]):
            assert forbidden not in clean_json_text, f"Leak fragment remained in clean_findings: {forbidden!r}"
        results.append(("PASS", "scrub.py --check passed (exit 0) on both scrubbed outputs with zero leaks"))

        # 4. False-positive control test
        chk_ctrl = _run([sys.executable, str(SCRUB), "--check", str(clean_control)])
        assert chk_ctrl.returncode == 0, f"False positive on clean_control.txt:\n{chk_ctrl.stdout}"
        results.append(("PASS", "False-positive control passed (placeholder_value, file paths, URLs exit 0)"))

        # 5. Schema validator passes on scrubbed array and every item has scrubbed: true
        val_arr = _run([sys.executable, str(VALIDATOR), str(clean_findings)])
        assert val_arr.returncode == 0, f"{val_arr.stdout}{val_arr.stderr}"
        scrubbed_arr = json.loads(clean_json_text)
        assert len(scrubbed_arr) == 2 and all(item["scrubbed"] is True for item in scrubbed_arr)
        results.append(("PASS", "Scrubbed array passed validate_finding.py (exit 0) with scrubbed=true"))

        # 6. Single finding object mode
        single_dirty.write_text(
            json.dumps(json.loads(dirty_findings.read_text(encoding="utf-8"))[0], indent=2) + "\n",
            encoding="utf-8",
        )
        assert _run([sys.executable, str(SCRUB), "--json", str(single_dirty), "--output", str(single_clean)]).returncode == 0
        assert _run([sys.executable, str(SCRUB), "--check", "--json", str(single_clean)]).returncode == 0
        assert _run([sys.executable, str(VALIDATOR), str(single_clean)]).returncode == 0
        assert json.loads(single_clean.read_text(encoding="utf-8"))["scrubbed"] is True
        results.append(("PASS", "Single finding object scrubbed, passed --check, and passed validate_finding.py"))

        # 7. AAIF SKILL.md validation
        sv = _run([sys.executable, str(SKILL_VALIDATOR), str(SKILL_DIR)])
        assert sv.returncode == 0, f"{sv.stdout}{sv.stderr}"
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

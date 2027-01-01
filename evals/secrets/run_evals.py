#!/usr/bin/env python3
"""Eval suite for shared/scan_secrets.py (signatures, entropy, noise filter, redaction, --staged)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
SCAN_SECRETS = REPO_ROOT / "shared" / "scan_secrets.py"


def _rmtree_safe(path: Path) -> None:
    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        def _onexc(func: Callable[..., Any], target: str, _exc: BaseException) -> None:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            func(target)
        shutil.rmtree(path, onexc=_onexc)
    else:
        shutil.rmtree(path, ignore_errors=True)


def _run(cmd: list[str], cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-secrets-"))
    try:
        # Build synthetic test tokens dynamically so static scanners don't flag this eval file
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"  # contains EXAMPLE -> filtered as noise
        real_like_aws = "AKIA" + "Q9X7K2M4N8P6R3T5"
        real_like_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        high_ent = "aB3$kL9!pQ2@zX7#mN5%vC8^wR4&yT6*"

        repo = tmp / "repo"
        repo.mkdir()
        (repo / "cfg.py").write_text(
            f'AWS_PLACEHOLDER = "{fake_aws}"\n'
            f'AWS_KEY = "{real_like_aws}"\n'
            f'GH_TOKEN = "{real_like_gh}"\n'
            f'api_secret = "{high_ent}"\n'
            'COMMIT_SHA = "0123456789abcdef0123456789abcdef01234567"\n'
            'REQ_ID = "550e8400-e29b-41d4-a716-446655440000"\n',
            encoding="utf-8",
        )
        out_json = tmp / "secrets.json"
        p = _run([sys.executable, str(SCAN_SECRETS), "--repo", str(repo), "--out", str(out_json), "--fail-on", "high"])
        assert p.returncode == 2, f"Expected exit 2, got {p.returncode}: {p.stderr}"
        raw_out = out_json.read_text(encoding="utf-8")
        # Mandatory redaction invariant: NEVER leak raw secret strings!
        assert real_like_aws not in raw_out, "Raw AWS key leaked in JSON!"
        assert real_like_gh not in raw_out, "Raw GitHub token leaked in JSON!"
        assert high_ent not in raw_out, "Raw high-entropy secret leaked in JSON!"

        findings = json.loads(raw_out)["findings"]
        providers = {f.get("provider") for f in findings}
        rules = {f["rule_id"] for f in findings}
        assert "aws-access-key" in providers and "github-classic-pat" in providers, providers
        assert "SEC-KEY-001" in rules and "SEC-ENT-001" in rules, rules
        assert not any(f["line"] in (1, 5, 6) for f in findings), f"Noise filter failed: {findings}"

        # Test --staged mode in temp git repo
        assert _run(["git", "init", "-b", "main"], cwd=repo).returncode == 0
        assert _run(["git", "config", "user.name", "eval"], cwd=repo).returncode == 0
        assert _run(["git", "config", "user.email", "eval@example.invalid"], cwd=repo).returncode == 0
        assert _run(["git", "add", "cfg.py"], cwd=repo).returncode == 0
        staged_out = tmp / "staged.json"
        ps = _run([sys.executable, str(SCAN_SECRETS), "--repo", str(repo), "--staged", "--out", str(staged_out), "--fail-on", "high"])
        assert ps.returncode == 2
        assert json.loads(staged_out.read_text(encoding="utf-8"))["finding_count"] >= 2

        print("PASS: signatures, Shannon entropy, noise filter, --staged, and strict redaction verified")
        return 0
    finally:
        _rmtree_safe(tmp)


if __name__ == "__main__":
    raise SystemExit(main())

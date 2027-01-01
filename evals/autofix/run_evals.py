#!/usr/bin/env python3
"""Eval suite for shared/autofix.py (dry-run non-mutation, --apply, round-trip syntax guards)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUTOFIX = REPO_ROOT / "shared" / "autofix.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-autofix-"))
    try:
        repo = tmp / "repo"
        (repo / ".github" / "workflows").mkdir(parents=True)
        py_file = repo / "app.py"
        orig_py = "import hashlib, yaml\ncfg = yaml.load(raw)\nd = hashlib.md5(b'x').hexdigest()\n"
        py_file.write_text(orig_py, encoding="utf-8")

        api_file = repo / "openapi.json"
        api_file.write_text(json.dumps({"openapi": "3.0.3", "servers": [{"url": "http://api.example.com"}]}), encoding="utf-8")

        mcp_file = repo / "mcp_tools.json"
        mcp_file.write_text(json.dumps({"tools": [{"name": "t1", "inputSchema": {"type": "object"}}]}), encoding="utf-8")

        wf_file = repo / ".github" / "workflows" / "ci.yml"
        wf_file.write_text("name: ci\non:\n  push:\njobs:\n  b:\n    runs-on: ubuntu-latest\n", encoding="utf-8")

        bad_py = repo / "broken.py"
        bad_py.write_text("def broken(:\n    yaml.load(x)\n", encoding="utf-8")

        patch_path = tmp / "fixes.patch"
        sum_path = tmp / "summary.json"
        pd = _run([sys.executable, str(AUTOFIX), "--repo", str(repo), "--out-patch", str(patch_path), "--out-json", str(sum_path)])
        assert pd.returncode == 0, pd.stderr
        assert py_file.read_text(encoding="utf-8") == orig_py, "Dry-run must NOT mutate files!"
        summary = json.loads(sum_path.read_text(encoding="utf-8"))
        assert summary["mode"] == "dry-run" and summary["patch_count"] == 4, summary
        assert len(summary["skipped"]) == 1 and summary["skipped"][0]["file"] == "broken.py", summary
        assert patch_path.read_text(encoding="utf-8").strip().startswith("--- a/")
        print("PASS: dry-run proposed 4 valid patches, skipped broken.py on ast round-trip, and mutated 0 files")

        pa = _run([sys.executable, str(AUTOFIX), "--repo", str(repo), "--apply"])
        assert pa.returncode == 0, pa.stderr
        fixed_py = py_file.read_text(encoding="utf-8")
        assert "yaml.safe_load(raw)" in fixed_py and "hashlib.sha256(" in fixed_py
        assert json.loads(api_file.read_text(encoding="utf-8"))["servers"][0]["url"] == "https://api.example.com"
        assert json.loads(mcp_file.read_text(encoding="utf-8"))["tools"][0]["inputSchema"]["additionalProperties"] is False
        assert "permissions:\n  contents: read" in wf_file.read_text(encoding="utf-8")
        print("PASS: --apply cleanly updated Python, OpenAPI, MCP schema, and GitHub workflow")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

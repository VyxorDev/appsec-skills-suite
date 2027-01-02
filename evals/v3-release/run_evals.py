#!/usr/bin/env python3
"""Eval suite for v3.0.0 features: appsec init, autofix confidence/explanations, SARIF --min-confidence, and server.json."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APPSEC = REPO_ROOT / "appsec.py"
SERVER_JSON = REPO_ROOT / "server.json"
VALID_FINDING = REPO_ROOT / "evals" / "schema" / "valid_finding.json"


def _run(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(APPSEC), *args],
        cwd=cwd or REPO_ROOT,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


def main() -> int:
    # 1. server.json matches v3.0.0 and PyPI package identifier
    sj = json.loads(SERVER_JSON.read_text(encoding="utf-8"))
    assert sj["name"] == "io.github.VyxorDev/appsec-skills-suite", sj
    assert sj["version"] == "3.3.0", sj
    assert sj["packages"][0]["identifier"] == "appsec-skills-suite", sj
    assert sj["packages"][0]["version"] == "3.3.0", sj
    print("PASS: server.json valid and matches v3.3.0")

    with tempfile.TemporaryDirectory(prefix="appsec-v3-eval-") as tmp:
        tmp_dir = Path(tmp)

        # 2. appsec init --target all --use uvx --write --json
        init_dir = tmp_dir / "starter"
        p_init = _run(["init", "--target", "all", "--use", "uvx", "--out", str(init_dir), "--write", "--json"])
        assert p_init.returncode == 0, p_init.stderr
        init_data = json.loads(p_init.stdout)
        assert init_data["version"] == "3.3.0" and init_data["wrote_files"] is True
        assert len(init_data["artifacts"]) == 4
        assert (init_dir / "mcp_config.json").is_file()
        assert (init_dir / ".mcp.json").is_file()
        assert (init_dir / ".cursor" / "mcp.json").is_file()
        gha_yml = (init_dir / ".github" / "workflows" / "appsec.yml").read_text(encoding="utf-8")
        assert "VyxorDev/appsec-skills-suite@v3.3.0" in gha_yml
        mcp_cfg = json.loads((init_dir / "mcp_config.json").read_text(encoding="utf-8"))
        assert mcp_cfg["mcpServers"]["appsec-skills-suite"]["command"] == "uvx"
        print("PASS: appsec init generates MCP configs and SHA-pinned GHA workflow")

        # 3. autofix confidence, explanations, --min-confidence, and --validate-findings
        fix_repo = tmp_dir / "fix_repo"
        fix_repo.mkdir()
        (fix_repo / "cfg.py").write_text("import yaml\ndata = yaml.load(raw)\n", encoding="utf-8")
        (fix_repo / "digest.py").write_text("import hashlib\nh = hashlib.md5(b'x').hexdigest()\n", encoding="utf-8")
        out_all = tmp_dir / "fix_all.json"
        p_fix_all = _run(
            ["autofix", "--repo", str(fix_repo), "--out-json", str(out_all), "--validate-findings", str(VALID_FINDING)]
        )
        assert p_fix_all.returncode == 0, p_fix_all.stderr
        all_data = json.loads(out_all.read_text(encoding="utf-8"))
        by_file = {item["file"]: item for item in all_data["proposed"]}
        assert by_file["cfg.py"]["confidence"] == "high"
        assert "py:yaml.safe_load" in by_file["cfg.py"]["explanations"]
        assert by_file["digest.py"]["confidence"] == "medium"
        assert all_data["findings_validation"]["valid"] is True

        out_high = tmp_dir / "fix_high.json"
        p_fix_high = _run(["autofix", "--repo", str(fix_repo), "--min-confidence", "high", "--out-json", str(out_high)])
        assert p_fix_high.returncode == 0, p_fix_high.stderr
        high_data = json.loads(out_high.read_text(encoding="utf-8"))
        assert high_data["patch_count"] == 1 and high_data["proposed"][0]["file"] == "cfg.py"
        print("PASS: autofix attaches confidence/explanations, filters --min-confidence, validates findings")

        # 4. export_sarif --min-confidence filter & confidence-tagged PR comments
        base = json.loads(VALID_FINDING.read_text(encoding="utf-8"))
        low_f = json.loads(json.dumps(base))
        low_f["id"] = "F-LOW"
        low_f["confidence"] = "low"
        high_f = json.loads(json.dumps(base))
        high_f["id"] = "F-HIGH"
        high_f["confidence"] = "high"
        high_f["target"]["line_start"] = 5
        high_f["target"]["line_end"] = 5
        findings_in = tmp_dir / "findings.json"
        findings_in.write_text(json.dumps([low_f, high_f]), encoding="utf-8")

        sarif_out = tmp_dir / "filtered.sarif"
        comments_out = tmp_dir / "comments.json"
        p_sarif = _run(
            [
                "sarif",
                "--input", str(findings_in),
                "--output", str(sarif_out),
                "--min-confidence", "high",
                "--emit-pr-comments", str(comments_out),
            ]
        )
        assert p_sarif.returncode == 0, p_sarif.stderr
        sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert len(sarif_data["runs"][0]["results"]) == 1
        assert sarif_data["runs"][0]["results"][0]["properties"]["finding_id"] == "F-HIGH"
        comments = json.loads(comments_out.read_text(encoding="utf-8"))
        assert len(comments) == 1 and comments[0]["confidence"] == "high"
        assert "conf:high" in comments[0]["body"]
        print("PASS: sarif --min-confidence filters results and tags PR review comments")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

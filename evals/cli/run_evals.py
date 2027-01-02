#!/usr/bin/env python3
"""Eval suite for unified zero-dependency CLI (appsec.py) and pyproject.toml packaging."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APPSEC = REPO_ROOT / "appsec.py"
PYPROJECT = REPO_ROOT / "pyproject.toml"
SHARED_DIR = REPO_ROOT / "shared"


def _run(
    args: list[str],
    *,
    cwd: Path | None = None,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(APPSEC), *args],
        cwd=cwd or REPO_ROOT,
        input=input_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        env=env,
        check=False,
    )


def main() -> int:
    # 1. --version
    pv = _run(["--version"])
    assert pv.returncode == 0, pv.stderr
    assert "4.0.0" in pv.stdout, pv.stdout
    print("PASS: appsec.py --version prints 4.0.0 and exits 0")

    # 2. list --json covers all 29 modules and every file exists
    pl = _run(["list", "--json"])
    assert pl.returncode == 0, pl.stderr
    list_data = json.loads(pl.stdout)
    assert list_data["count"] == 29, list_data
    assert len(list_data["commands"]) == 29, list_data
    listed_modules = {c["module"] for c in list_data["commands"]}
    actual_modules = {p.name for p in SHARED_DIR.glob("*.py") if p.name != "__init__.py"}
    assert listed_modules == actual_modules, f"mismatch: {listed_modules ^ actual_modules}"
    for mod in listed_modules:
        assert (SHARED_DIR / mod).is_file(), f"missing module: {mod}"
    print("PASS: appsec.py list --json registers all 29 shared/*.py modules with zero orphans")

    # 3. doctor exits 0 and confirms 8 packs / all rules (>= 120, every pack >= 15 for light packs)
    actual_packs = sorted((SHARED_DIR / "rule_packs").glob("*.json"))
    actual_rules = sum(len(json.loads(pf.read_text(encoding="utf-8"))) for pf in actual_packs)
    pd = _run(["doctor", "--json"])
    assert pd.returncode == 0, f"{pd.stdout}\n{pd.stderr}"
    doc = json.loads(pd.stdout)
    assert doc["status"] == "ok", doc
    assert doc["rule_packs_count"] == len(actual_packs) == 8, doc
    assert doc["rules_count"] == actual_rules and doc["rules_count"] >= 120, doc
    assert doc["finding_schema_readable"] is True, doc
    assert doc["missing_modules"] == [], doc
    print(f"PASS: appsec.py doctor confirms {len(actual_packs)} rule packs, {actual_rules} rules, readable schema, 29/29 modules")

    # 4. --help pass-through on multiple subcommands
    for subcmd in ("scan", "taint", "mcp-audit", "aibom", "policy-check", "strip-comments"):
        ph = _run([subcmd, "--help"])
        assert ph.returncode == 0, f"{subcmd} --help failed: {ph.stderr}"
        assert "usage:" in ph.stdout.lower(), f"{subcmd} --help missing usage: {ph.stdout}"
    print("PASS: --help pass-through verified on 6 subcommands")

    # 5. Execution from external cwd outside repo
    tmp = Path(tempfile.mkdtemp(prefix="appsec-cli-eval-"))
    try:
        ext_cwd = tmp / "outside"
        ext_cwd.mkdir()

        # 5a. scan exit-code propagation (vulnerable -> 2, patched -> 0)
        vuln_repo = tmp / "vuln_repo"
        vuln_repo.mkdir()
        (vuln_repo / "app.py").write_text(
            "import subprocess\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        vuln_out = tmp / "vuln_scan.json"
        ps_vuln = _run(
            ["scan", "--repo", str(vuln_repo), "--packs", "web_api", "--fail-on", "high", "--out", str(vuln_out)],
            cwd=ext_cwd,
        )
        assert ps_vuln.returncode == 2, f"expected exit 2 on vuln fixture, got {ps_vuln.returncode}: {ps_vuln.stdout} {ps_vuln.stderr}"
        assert json.loads(vuln_out.read_text(encoding="utf-8"))["candidate_count"] > 0, vuln_out.read_text(encoding="utf-8")

        clean_repo = tmp / "clean_repo"
        clean_repo.mkdir()
        (clean_repo / "app.py").write_text(
            "import subprocess\ndef run(cmd):\n    return subprocess.run([cmd], shell=False)\n",
            encoding="utf-8",
        )
        clean_out = tmp / "clean_scan.json"
        ps_clean = _run(
            ["scan", "--repo", str(clean_repo), "--packs", "web_api", "--fail-on", "high", "--out", str(clean_out)],
            cwd=ext_cwd,
        )
        assert ps_clean.returncode == 0, f"expected exit 0 on clean fixture, got {ps_clean.returncode}: {ps_clean.stdout} {ps_clean.stderr}"
        assert json.loads(clean_out.read_text(encoding="utf-8"))["candidate_count"] == 0, clean_out.read_text(encoding="utf-8")
        print("PASS: external-cwd scan propagates exact exit codes (vuln=2, clean=0)")

        # 5b. secrets from external cwd
        psec = _run(["secrets", "--repo", str(clean_repo), "--fail-on", "high"], cwd=ext_cwd)
        assert psec.returncode == 0, psec.stderr
        print("PASS: external-cwd secrets scan exits 0 on clean repo")

        # 5c. policy-check from external cwd
        policy_file = tmp / ".appsec.toml"
        policy_file.write_text('[scan]\nexclude_paths = ["vendor/*"]\nfail_on = "high"\n', encoding="utf-8")
        ppol = _run(["policy-check", "--policy", str(policy_file)], cwd=ext_cwd)
        assert ppol.returncode == 0, ppol.stderr
        pol_data = json.loads(ppol.stdout)
        assert pol_data["scan"]["fail_on"] == "high", pol_data
        print("PASS: external-cwd policy-check validates TOML policy")

        # 5d. strip-comments from external cwd
        sample_py = tmp / "sample.py"
        sample_py.write_text("x = 1  # secret comment\ny = 2\n", encoding="utf-8")
        pstrip = _run(["strip-comments", "--file", str(sample_py)], cwd=ext_cwd)
        assert pstrip.returncode == 0, pstrip.stderr
        assert "secret comment" not in pstrip.stdout, pstrip.stdout
        assert "x = 1" in pstrip.stdout and "y = 2" in pstrip.stdout, pstrip.stdout
        assert len(pstrip.stdout.splitlines()) == 2, pstrip.stdout
        print("PASS: external-cwd strip-comments removes comments while preserving lines")

        # 5e. mcp-serve stdio handshake with PYTHONUTF8=0 and zero stray stdout lines
        env_utf8_0 = os.environ.copy()
        env_utf8_0["PYTHONUTF8"] = "0"
        mcp_req = (
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "eval", "version": "1.0"}},
            })
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            + "\n"
        )
        pmcp = _run(["mcp-serve"], cwd=ext_cwd, input_text=mcp_req, env=env_utf8_0)
        assert pmcp.returncode == 0, pmcp.stderr
        out_lines = [ln for ln in pmcp.stdout.splitlines() if ln.strip()]
        assert len(out_lines) == 2, f"expected exactly 2 JSON-RPC lines on stdout, got {len(out_lines)}: {pmcp.stdout!r}"
        r1 = json.loads(out_lines[0])
        r2 = json.loads(out_lines[1])
        assert r1["id"] == 1 and r1["result"]["serverInfo"]["version"] == "4.0.0", r1
        assert r2["id"] == 2 and len(r2["result"]["tools"]) > 0, r2
        print("PASS: mcp-serve stdio handshake clean with PYTHONUTF8=0 (2/2 JSON-RPC lines, 0 stray output)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 6. pyproject.toml validation via stdlib tomllib
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    proj = data["project"]
    assert proj["name"] == "appsec-skills-suite", proj
    assert proj["version"] == "4.0.0", proj
    assert proj["requires-python"] == ">=3.11", proj
    assert proj["dependencies"] == [], proj
    scripts = proj["scripts"]
    assert scripts["appsec"] == "appsec:main", scripts
    assert scripts["appsec-mcp"] == "appsec:main_mcp", scripts
    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert "*.json" in pkg_data.get("shared", []), pkg_data
    assert "*.json" in pkg_data.get("shared.rule_packs", []), pkg_data
    assert (SHARED_DIR / "finding-schema.json").is_file()
    assert list((SHARED_DIR / "rule_packs").glob("*.json"))
    print("PASS: pyproject.toml valid (zero runtime deps, console scripts, package-data JSONs exist)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

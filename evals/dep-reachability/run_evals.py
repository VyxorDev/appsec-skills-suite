#!/usr/bin/env python3
"""Eval suite #35: Static Dependency Reachability -> CycloneDX 1.7 Auto-VEX Mapping."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REACH = REPO_ROOT / "shared" / "dep_reachability.py"
TRIAGE = REPO_ROOT / "shared" / "triage_queue.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-eval35-"))
    try:
        # (a) Python mixed: requests (reachable), beautifulsoup4->bs4 (reachable), pytest (dev-only), pyyaml (unused)
        py_repo = tmp / "py_repo"
        (py_repo / "src").mkdir(parents=True)
        (py_repo / "tests").mkdir(parents=True)
        (py_repo / "pyproject.toml").write_text(
            '[project]\nname = "demo"\nversion = "0.1.0"\n'
            'dependencies = ["requests==2.32.3", "beautifulsoup4==4.12.3", "pyyaml==6.0.2"]\n'
            '[project.optional-dependencies]\ndev = ["pytest>=8.0"]\n',
            encoding="utf-8",
        )
        (py_repo / "src" / "client.py").write_text(
            "import requests\nfrom bs4 import BeautifulSoup\n"
            "def fetch(url):\n    r = requests.get(url)\n    return BeautifulSoup(r.text, 'html.parser')\n",
            encoding="utf-8",
        )
        (py_repo / "tests" / "test_client.py").write_text("import pytest\ndef test_ok():\n    assert True\n", encoding="utf-8")

        out_py = tmp / "py_reach.json"
        vex1 = tmp / "vex1.cdx.json"
        vex2 = tmp / "vex2.cdx.json"
        assert _run([sys.executable, str(REACH), "--repo", str(py_repo), "--out", str(out_py), "--emit-vex", str(vex1), "--product-name", "demo", "--deterministic", "--fail-on-unused"]).returncode == 2
        assert _run([sys.executable, str(REACH), "--repo", str(py_repo), "--emit-vex", str(vex2), "--product-name", "demo", "--deterministic"]).returncode == 0
        assert vex1.read_text(encoding="utf-8") == vex2.read_text(encoding="utf-8"), "Auto-VEX must be deterministic!"

        py_rep = json.loads(out_py.read_text(encoding="utf-8"))
        by_name = {d["name"]: d for d in py_rep["dependencies"]}
        assert by_name["requests"]["classification"] == "reachable" and by_name["requests"]["call_site_count"] >= 1
        assert by_name["beautifulsoup4"]["classification"] == "reachable", by_name["beautifulsoup4"]
        assert by_name["pytest"]["classification"] == "dev-only"
        assert by_name["pyyaml"]["classification"] == "unused"
        assert by_name["pyyaml"]["vex_state"] == "not_affected" and by_name["pyyaml"]["vex_justification"] == "code_not_present"

        vex_doc = json.loads(vex1.read_text(encoding="utf-8"))
        assert vex_doc["bomFormat"] == "CycloneDX" and vex_doc["specVersion"] == "1.7"
        vex_by_id = {v["id"]: v for v in vex_doc["vulnerabilities"]}
        assert vex_by_id["REACHABILITY-PYPI-pyyaml"]["analysis"]["state"] == "not_affected"
        assert vex_by_id["REACHABILITY-PYPI-pyyaml"]["analysis"]["justification"] == "code_not_present"
        assert vex_by_id["REACHABILITY-PYPI-pytest"]["analysis"]["justification"] == "code_not_reachable"

        # (b) npm package-lock.json + scoped subpath import
        js_repo = tmp / "js_repo"
        (js_repo / "src").mkdir(parents=True)
        (js_repo / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"dependencies": {"@aws-sdk/client-s3": "^3.0.0", "left-pad": "^1.3.0"}},
                        "node_modules/@aws-sdk/client-s3": {"version": "3.600.0"},
                        "node_modules/left-pad": {"version": "1.3.0"},
                    },
                }
            ),
            encoding="utf-8",
        )
        (js_repo / "src" / "index.js").write_text('import { S3Client } from "@aws-sdk/client-s3/commands";\n', encoding="utf-8")
        out_js = tmp / "js_reach.json"
        assert _run([sys.executable, str(REACH), "--repo", str(js_repo), "--out", str(out_js)]).returncode == 0
        js_by_name = {d["name"]: d for d in json.loads(out_js.read_text(encoding="utf-8"))["dependencies"]}
        assert js_by_name["@aws-sdk/client-s3"]["classification"] == "reachable"
        assert js_by_name["left-pad"]["classification"] == "unused"

        # (c) Go go.mod direct vs // indirect
        go_repo = tmp / "go_repo"
        go_repo.mkdir()
        (go_repo / "go.mod").write_text(
            "module example.com/app\n\ngo 1.22\n\nrequire (\n"
            "\tgithub.com/pkg/errors v0.9.1\n"
            "\tgolang.org/x/sys v0.1.0 // indirect\n"
            "\tgithub.com/unused/mod v1.0.0\n"
            ")\n",
            encoding="utf-8",
        )
        (go_repo / "main.go").write_text('package main\nimport (\n\t"github.com/pkg/errors"\n)\nfunc main() { _ = errors.New("x") }\n', encoding="utf-8")
        out_go = tmp / "go_reach.json"
        assert _run([sys.executable, str(REACH), "--repo", str(go_repo), "--out", str(out_go)]).returncode == 0
        go_by_name = {d["name"]: d for d in json.loads(out_go.read_text(encoding="utf-8"))["dependencies"]}
        assert "golang.org/x/sys" not in go_by_name, "indirect Go dep should be skipped"
        assert go_by_name["github.com/pkg/errors"]["classification"] == "reachable"
        assert go_by_name["github.com/unused/mod"]["classification"] == "unused"

        # (d) Dynamic import downgrades unused -> in_triage (never fake not_affected!)
        dyn_repo = tmp / "dyn_repo"
        dyn_repo.mkdir()
        (dyn_repo / "requirements.txt").write_text("mystery-plugin==1.0.0\n", encoding="utf-8")
        (dyn_repo / "loader.py").write_text("import importlib\ndef load(name):\n    return importlib.import_module(name)\n", encoding="utf-8")
        out_dyn = tmp / "dyn_reach.json"
        dyn_vex = tmp / "dyn_vex.cdx.json"
        assert _run([sys.executable, str(REACH), "--repo", str(dyn_repo), "--out", str(out_dyn), "--emit-vex", str(dyn_vex), "--deterministic"]).returncode == 0
        dyn_rep = json.loads(out_dyn.read_text(encoding="utf-8"))
        assert dyn_rep["summary"]["dynamic_imports_detected"]["pypi"] is True
        assert dyn_rep["dependencies"][0]["vex_state"] == "in_triage"
        dvex = json.loads(dyn_vex.read_text(encoding="utf-8"))
        assert dvex["vulnerabilities"][0]["analysis"]["state"] == "in_triage"

        # (e) triage_queue.py integration annotates DEP-* cards with reachability
        cards_path = tmp / "cards.json"
        cards_path.write_text(json.dumps([{"rule_id": "DEP-PIN-001", "package": "pyyaml", "file": "pyproject.toml", "line_start": 1, "line_end": 1}]), encoding="utf-8")
        st_dir = tmp / "triage_state"
        assert _run([sys.executable, str(TRIAGE), "init", "--cards", str(cards_path), "--state-dir", str(st_dir), "--reachability-json", str(out_py)]).returncode == 0
        nxt = json.loads(_run([sys.executable, str(TRIAGE), "next", "--state-dir", str(st_dir)]).stdout)
        assert nxt["reachability"] == "unused", nxt

        print("PASS: eval #35 dependency reachability & Auto-VEX (Python alias, npm lockfile, Go direct, dynamic->in_triage, triage integration)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Eval suite for v3.2.0 engineering upgrades: AST/context checks, CI-EXPR-001 env boundary, expanded taint sources/sinks, new autofix transforms, and --prune-baseline."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APPSEC = REPO_ROOT / "appsec.py"


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(APPSEC), *args],
        cwd=REPO_ROOT,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="appsec-v32-eval-") as tmp:
        root = Path(tmp)

        # 1. AST/context checks suppress multi-arg static path.join, Python static os.path.join, literal URL/redirect
        ctx_repo = root / "ctx"
        ctx_repo.mkdir()
        (ctx_repo / "app.js").write_text(
            "const a = path.join(__dirname, '..', 'controllers', 'home');\n"
            "res.redirect('/login');\n"
            "res.redirect('http://example.com/' + req.vhost[0]);\n",
            encoding="utf-8",
        )
        (ctx_repo / "app.py").write_text(
            '"""Example:\n>>> r = requests.get(url)\n"""\n'
            "import os, requests\n"
            "cfg = os.path.join(os.path.dirname(__file__), 'cfg.yml')\n"
            "r = requests.get('https://example.com')\n",
            encoding="utf-8",
        )
        wf = ctx_repo / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text(
            "on:\n  issues:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: |\n          echo safe\n"
            "      - env:\n          URL: ${{ github.event.issue.html_url }}\n"
            "        run: echo \"$URL\"\n",
            encoding="utf-8",
        )
        ctx_out = root / "ctx-scan.json"
        p = _run(["scan", "--repo", str(ctx_repo), "--packs", "web_api,cicd_iac", "--out", str(ctx_out)])
        assert p.returncode == 0, p.stderr
        hits = [(c["rule_id"], c["file"], c["line_start"]) for c in json.loads(ctx_out.read_text(encoding="utf-8"))["candidates"]]
        assert hits == [("WEB-REDIR-001", "app.js", 3)], f"Unexpected hits: {hits}"
        print("PASS: AST/context checks suppress static/docstring/env-boundary FPs while catching real redirect")

        # 2. Expanded ast_taint sources/sinks (click.prompt, express req.vhost, chi.URLParam)
        t_repo = root / "taint_repo"
        t_repo.mkdir()
        (t_repo / "cli.py").write_text(
            "import click\n"
            "def main():\n"
            "    val = click.prompt('expr')\n"
            "    return eval(val)\n",
            encoding="utf-8",
        )
        (t_repo / "srv.js").write_text(
            "function handle(req, res) {\n"
            "  const next = req.vhost[0];\n"
            "  res.redirect(next);\n"
            "}\n",
            encoding="utf-8",
        )
        (t_repo / "main.go").write_text(
            "package main\n"
            "import (\"net/http\"; \"os\"; \"github.com/go-chi/chi\")\n"
            "func h(w http.ResponseWriter, r *http.Request) {\n"
            "  id := chi.URLParam(r, \"id\")\n"
            "  os.Open(id)\n"
            "}\n",
            encoding="utf-8",
        )
        t_out = root / "taint.json"
        pt = _run(["taint", "--repo", str(t_repo), "--out", str(t_out)])
        assert pt.returncode == 0, pt.stderr
        t_rules = {f["rule_id"] for f in json.loads(t_out.read_text(encoding="utf-8"))["findings"]}
        assert "AST-CODE-001" in t_rules, t_rules
        assert "TAINT-JS-REDIR-001" in t_rules, t_rules
        assert "TAINT-GO-PATH-001" in t_rules, t_rules
        print(f"PASS: expanded ast_taint caught Python click, JS req.vhost, and Go chi.URLParam ({sorted(t_rules)})")

        # 3. Expanded autofix transforms (py:requests.timeout, docker:non-root-user, gha:persist-credentials-false)
        af_repo = root / "af_repo"
        (af_repo / ".github" / "workflows").mkdir(parents=True)
        (af_repo / "client.py").write_text("import requests\nr = requests.get(target_url)\n", encoding="utf-8")
        (af_repo / "Dockerfile").write_text("FROM python:3.12-slim\nWORKDIR /app\nCMD [\"python\", \"app.py\"]\n", encoding="utf-8")
        (af_repo / ".github" / "workflows" / "ci.yml").write_text(
            "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            "      - run: echo ok\n",
            encoding="utf-8",
        )
        af_out = root / "af.json"
        pa = _run(["autofix", "--repo", str(af_repo), "--out-json", str(af_out)])
        assert pa.returncode == 0, pa.stderr
        af_data = json.loads(af_out.read_text(encoding="utf-8"))
        all_transforms = {t for item in af_data["proposed"] for t in item["transforms"]}
        assert {"py:requests.timeout", "docker:non-root-user", "gha:persist-credentials-false"} <= all_transforms, all_transforms
        print("PASS: autofix proposes py:requests.timeout, docker:non-root-user, gha:persist-credentials-false")

        # 4. --prune-baseline removes expired and stale entries while keeping live entries
        bp_repo = root / "bp_repo"
        bp_repo.mkdir()
        (bp_repo / "vuln.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
        baseline = root / "baseline.json"
        bp_out = root / "bp-scan.json"
        p_w = _run(["scan", "--repo", str(bp_repo), "--packs", "web_api", "--write-baseline", str(baseline), "--out", str(bp_out)])
        assert p_w.returncode == 0, p_w.stderr
        bdata = json.loads(baseline.read_text(encoding="utf-8"))
        assert len(bdata["entries"]) == 1
        live_fp = bdata["entries"][0]["fingerprint"]
        bdata["entries"].append({"fingerprint": "fp_v1:stale00000000000000000000000000000000000000000000000000000000"})
        bdata["entries"].append({"fingerprint": "fp_v1:expired0000000000000000000000000000000000000000000000000000", "expires_at": "2020-01-01"})
        baseline.write_text(json.dumps(bdata, indent=2), encoding="utf-8")
        p_p = _run(["scan", "--repo", str(bp_repo), "--packs", "web_api", "--baseline", str(baseline), "--prune-baseline", "--out", str(bp_out)])
        assert p_p.returncode == 0, p_p.stderr
        assert "BASELINE_PRUNED: removed=2 kept=1" in p_p.stdout, p_p.stdout
        kept = json.loads(baseline.read_text(encoding="utf-8"))["entries"]
        assert len(kept) == 1 and kept[0]["fingerprint"] == live_fp, kept
        print("PASS: --prune-baseline removed stale & expired entries and kept live entry")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

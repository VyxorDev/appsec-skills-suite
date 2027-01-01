#!/usr/bin/env python3
"""Eval suite for shared/ast_taint.py (all 6 sinks, sanitizers, LLM sources, syntax errors, ignores)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AST_TAINT = REPO_ROOT / "shared" / "ast_taint.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-ast-taint-"))
    try:
        (tmp / "vuln.py").write_text(
            "import os, pickle, subprocess, sqlite3, urllib.request\n"
            "from pathlib import Path\n"
            "def f_cmd(request):\n"
            "    host = request.args['host']\n"
            "    cmd = f'ping -c 1 {host}'\n"
            "    os.system(cmd)\n"
            "def f_code(llm):\n"
            "    out = llm.invoke('hi')\n"
            "    eval(out)\n"
            "def f_sqli(request, cur):\n"
            "    name = request.form['name']\n"
            "    q = 'SELECT * FROM u WHERE n=' + name\n"
            "    cur.execute(q)\n"
            "def f_deser(request):\n"
            "    blob = request.data\n"
            "    return pickle.loads(blob)\n"
            "def f_ssrf(request):\n"
            "    url = request.json['url']\n"
            "    return urllib.request.urlopen(url)\n"
            "def f_path(request):\n"
            "    p = request.args['file']\n"
            "    return Path(p).read_text()\n",
            encoding="utf-8",
        )
        (tmp / "safe.py").write_text(
            "import os, shlex, subprocess, yaml\n"
            "from pathlib import Path\n"
            "def f_cmd_safe(request):\n"
            "    host = shlex.quote(request.args['host'])\n"
            "    os.system(host)\n"
            "def f_cmd_suppressed(request):\n"
            "    host = request.args['host']\n"
            "    os.system(host)  # appsec-ignore: AST-CMD-001 -- reason: audited\n"
            "def f_sqli_safe(request, cur):\n"
            "    name = request.args['name']\n"
            "    cur.execute('SELECT * FROM u WHERE n=?', (name,))\n"
            "def f_deser_safe(request):\n"
            "    raw = request.data\n"
            "    return yaml.load(raw, Loader=yaml.SafeLoader)\n"
            "def f_path_safe(base, request):\n"
            "    p = (Path(base).resolve() / request.args['file']).resolve()\n"
            "    if not p.is_relative_to(Path(base).resolve()):\n"
            "        raise ValueError('bad')\n"
            "    return p.read_text()\n",
            encoding="utf-8",
        )
        (tmp / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

        out_json = tmp / "taint.json"
        p = _run([sys.executable, str(AST_TAINT), "--repo", str(tmp), "--out", str(out_json), "--fail-on", "high"])
        assert p.returncode == 2, f"Expected exit 2, got {p.returncode}: {p.stderr}"
        report = json.loads(out_json.read_text(encoding="utf-8"))
        assert report["syntax_errors_skipped"] == 1, report
        assert report["suppressed_count"] == 1, report

        vuln_rules = {f["rule_id"] for f in report["findings"] if f["file"] == "vuln.py"}
        expected = {"AST-CMD-001", "AST-CODE-001", "AST-SQLI-001", "AST-DESER-001", "AST-SSRF-001", "AST-PATH-001"}
        assert vuln_rules == expected, f"Expected {sorted(expected)}, got {sorted(vuln_rules)}"

        safe_hits = [f for f in report["findings"] if f["file"] == "safe.py"]
        assert not safe_hits, f"Unexpected FP on safe.py: {safe_hits}"

        code_finding = next(f for f in report["findings"] if f["rule_id"] == "AST-CODE-001")
        assert code_finding["owasp_agentic"] == "ASI05" and code_finding["source_line"] < code_finding["sink_line"]
        print("PASS: all 6 AST taint sinks detected (incl. LLM source -> ASI05)")
        print("PASS: sanitizers, parameterized SQL, SafeLoader, resolve+is_relative_to, inline ignore, and SyntaxError handled")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

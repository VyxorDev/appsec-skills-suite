#!/usr/bin/env python3
"""Eval suite #34: Inter-Procedural AST Taint v2 + Sink-Specific Sanitizers."""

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
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-eval34-"))
    try:
        # (a) 3-hop cross-file taint (app.py -> helpers.py -> runner.py) vs shlex.quote safe wrapper
        mh = tmp / "multihop"
        mh.mkdir()
        (mh / "runner.py").write_text(
            "import subprocess\n"
            "def run_shell(cmd):\n"
            "    return subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        (mh / "helpers.py").write_text(
            "import shlex\n"
            "def format_cmd(arg):\n"
            "    return f'ping -c 1 {arg}'\n"
            "def safe_format_cmd(arg):\n"
            "    return f'ping -c 1 {shlex.quote(arg)}'\n",
            encoding="utf-8",
        )
        (mh / "app.py").write_text(
            "from helpers import format_cmd, safe_format_cmd\n"
            "from runner import run_shell\n"
            "def bad_handler(request):\n"
            "    host = request.args['host']\n"
            "    cmd = format_cmd(host)\n"
            "    return run_shell(cmd)\n"
            "def good_handler(request):\n"
            "    host = request.args['host']\n"
            "    cmd = safe_format_cmd(host)\n"
            "    return run_shell(cmd)\n",
            encoding="utf-8",
        )
        p_mh = _run([sys.executable, str(AST_TAINT), "--repo", str(mh), "--out", str(tmp / "mh.json"), "--fail-on", "critical"])
        assert p_mh.returncode == 2, f"Expected exit 2 on 3-hop taint: {p_mh.stdout} {p_mh.stderr}"
        mh_rep = json.loads((tmp / "mh.json").read_text(encoding="utf-8"))
        assert mh_rep["finding_count"] == 1, f"Expected EXACTLY 1 finding (0 FP on safe_format_cmd): {mh_rep['findings']}"
        f0 = mh_rep["findings"][0]
        assert f0["rule_id"] == "AST-CMD-001" and f0["interprocedural"] is True, f0
        assert len(f0["call_chain"]) >= 2, f0

        # (b) Cross-sink precision: html.escape does NOT sanitize os.system!
        xs = tmp / "cross_sink"
        xs.mkdir()
        (xs / "xs.py").write_text(
            "import html, os, shlex, subprocess\n"
            "def bad_cross(request):\n"
            "    val = html.escape(request.args['x'])\n"
            "    os.system(val)\n"
            "def safe_cmd(request):\n"
            "    val = shlex.quote(request.args['x'])\n"
            "    subprocess.run(val, shell=True)\n",
            encoding="utf-8",
        )
        p_xs = _run([sys.executable, str(AST_TAINT), "--repo", str(xs), "--out", str(tmp / "xs.json"), "--fail-on", "critical"])
        assert p_xs.returncode == 2
        xs_f = json.loads((tmp / "xs.json").read_text(encoding="utf-8"))["findings"]
        assert len(xs_f) == 1 and xs_f[0]["scope"] == "bad_cross", xs_f

        # (c) Variable-bound path confinement: guarding var `a` must NOT sanitize unrelated var `b`!
        pb = tmp / "path_bind"
        pb.mkdir()
        (pb / "pb.py").write_text(
            "from pathlib import Path\n"
            "def bad_unrelated(base, request):\n"
            "    a = (Path(base) / 'ok.txt').resolve()\n"
            "    if not a.is_relative_to(Path(base).resolve()):\n"
            "        raise ValueError('bad')\n"
            "    b = Path(request.args['evil'])\n"
            "    return b.read_text()\n"
            "def good_bound(base, request):\n"
            "    target = (Path(base) / request.args['name']).resolve()\n"
            "    if not target.is_relative_to(Path(base).resolve()):\n"
            "        raise ValueError('bad')\n"
            "    return target.read_text()\n",
            encoding="utf-8",
        )
        p_pb = _run([sys.executable, str(AST_TAINT), "--repo", str(pb), "--out", str(tmp / "pb.json"), "--fail-on", "high"])
        assert p_pb.returncode == 2
        pb_f = json.loads((tmp / "pb.json").read_text(encoding="utf-8"))["findings"]
        assert len(pb_f) == 1 and pb_f[0]["scope"] == "bad_unrelated", pb_f

        # (d) Parameterized SQL: constant query + params clean; f-string query + empty () tuple MUST fire!
        sq = tmp / "sql"
        sq.mkdir()
        (sq / "sq.py").write_text(
            "def bad_sql_empty_tuple(request, cur):\n"
            "    tbl = request.args['tbl']\n"
            "    cur.execute(f'SELECT * FROM {tbl}', ())\n"
            "def good_sql_params(request, cur):\n"
            "    uid = request.args['id']\n"
            "    cur.execute('SELECT * FROM users WHERE id=?', (uid,))\n"
            "def good_sql_kw(request, cur):\n"
            "    uid = request.args['id']\n"
            "    cur.execute('SELECT * FROM users WHERE id=:id', parameters={'id': uid})\n",
            encoding="utf-8",
        )
        p_sq = _run([sys.executable, str(AST_TAINT), "--repo", str(sq), "--out", str(tmp / "sq.json"), "--fail-on", "high"])
        assert p_sq.returncode == 2
        sq_f = json.loads((tmp / "sq.json").read_text(encoding="utf-8"))["findings"]
        assert len(sq_f) == 1 and sq_f[0]["scope"] == "bad_sql_empty_tuple", sq_f

        # (e) Mutual recursion cycle terminates cleanly under MAX_ITERATIONS
        rec = tmp / "rec"
        rec.mkdir()
        (rec / "cycle.py").write_text(
            "def a(x):\n    return b(x)\n"
            "def b(y):\n    return a(y)\n",
            encoding="utf-8",
        )
        p_rec = _run([sys.executable, str(AST_TAINT), "--repo", str(rec), "--out", str(tmp / "rec.json")])
        assert p_rec.returncode == 0
        rec_rep = json.loads((tmp / "rec.json").read_text(encoding="utf-8"))
        assert rec_rep["finding_count"] == 0 and rec_rep["iterations_used"] <= 5

        print("PASS: eval #34 AST taint v2 (3-hop inter-proc, cross-sink sanitizer, variable-bound path, SQL empty tuple, cycle safety)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

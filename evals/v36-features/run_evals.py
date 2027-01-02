#!/usr/bin/env python3
"""Eval suite covering features 61-80."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APPSEC = REPO_ROOT / "appsec.py"


def _run(args: list[str], *, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(APPSEC), *args],
        cwd=REPO_ROOT,
        input=input_bytes,
        capture_output=True,
        check=False,
    )


def _lsp_msg(obj: dict) -> bytes:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="appsec-v36-eval-") as tmp:
        root = Path(tmp)

        # 1. Rules 61-68 & 74 (isolated files to avoid cross-rule guard windows)
        r_repo = root / "rules"
        r_repo.mkdir()
        (r_repo / "csrf.py").write_text("@csrf_exempt\ndef post(): pass\n", encoding="utf-8")
        (r_repo / "norm.py").write_text("from urllib.parse import unquote\nx = unquote(unquote(p))\n", encoding="utf-8")
        (r_repo / "host.py").write_text("reset_url = f'https://{request.host}/pw'\n", encoding="utf-8")
        (r_repo / "ssti.py").write_text("render_template_string(user_tpl)\n", encoding="utf-8")
        (r_repo / "rl.py").write_text("@app.post('/login')\ndef login(): pass\n", encoding="utf-8")
        (r_repo / "up.py").write_text("request.files['f'].save(name)\n", encoding="utf-8")
        (r_repo / "ws.js").write_text("const s = new WebSocket('ws://evil.example/s');\n", encoding="utf-8")
        (r_repo / "tls.go").write_text("c := &tls.Config{InsecureSkipVerify: true}\n", encoding="utf-8")
        (r_repo / "ffi.py").write_text("import ctypes\nctypes.CDLL(dyn_path)\n", encoding="utf-8")
        sc_out = root / "sc.json"
        ps = _run(["scan", "--repo", str(r_repo), "--packs", "web_api,systems_go_rust", "--out", str(sc_out)])
        assert ps.returncode == 0, ps.stderr.decode("utf-8", "replace")
        hits = {c["rule_id"] for c in json.loads(sc_out.read_text(encoding="utf-8"))["candidates"]}
        expected = {
            "WEB-CSRF-001", "WEB-NORM-001", "WEB-HOST-001", "WEB-SSTI-001",
            "WEB-RATELIMIT-001", "WEB-UPLOAD-001", "WEB-WS-001", "WEB-TLS-HARDEN-001", "SYS-FFI-001",
        }
        assert expected <= hits, f"Missing: {sorted(expected - hits)}"
        print("PASS: web/auth/SSTI/TLS/FFI rules (9/9 detected)")

        # 2. #69 Reverse-proxy (Nginx) & #70 DB config/migration linter
        infra = root / "infra"
        infra.mkdir()
        (infra / "nginx.conf").write_text(
            "server {\n  autoindex on;\n  location /static {\n    alias /var/www/static/;\n  }\n  location /metrics {}\n}\n",
            encoding="utf-8",
        )
        (infra / "pg_hba.conf").write_text("host all all 0.0.0.0/0 trust\n", encoding="utf-8")
        (infra / "001_init.sql").write_text("GRANT ALL ON *.* TO 'app'@'%';\nCREATE USER u IDENTIFIED BY 'plaintext123';\n", encoding="utf-8")
        iac_out = root / "iac.json"
        pi = _run(["iac-audit", "--repo", str(infra), "--out", str(iac_out)])
        assert pi.returncode == 0, pi.stderr.decode("utf-8", "replace")
        irids = {f["rule_id"] for f in json.loads(iac_out.read_text(encoding="utf-8"))["findings"]}
        assert {"IAC-PROXY-001", "IAC-DB-001"} <= irids, irids
        print("PASS: #69 Nginx proxy and #70 DB/pg_hba.conf checks")

        # 3. #71 CI artifact & release integrity checker
        wfr = root / "wf"
        wfd = wfr / ".github" / "workflows"
        wfd.mkdir(parents=True)
        (wfd / "release.yml").write_text(
            "on: push\npermissions:\n  contents: read\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/upload-artifact@0123456789012345678901234567890123456789\n"
            "        with:\n          path: .env\n"
            "      - run: gh release create v1.0 dist/*\n",
            encoding="utf-8",
        )
        wf_out = root / "wf.json"
        pw = _run(["workflows", "--repo", str(wfr), "--out", str(wf_out), "--fail-on", "high"])
        assert pw.returncode == 2
        wrids = {f["rule_id"] for f in json.loads(wf_out.read_text(encoding="utf-8"))["findings"]}
        assert {"GHA-ARTIFACT-SECRET-001", "GHA-RELEASE-INTEGRITY-001"} <= wrids, wrids
        print("PASS: #71 CI artifact secret upload & release integrity checks")

        # 4. #72 Secret rotation age checker (--max-secret-age)
        sr = root / "sec_rot"
        sr.mkdir()
        (sr / ".env.example").write_text("API_KEY=placeholder\n", encoding="utf-8")
        subprocess.run(["git", "init"], cwd=sr, capture_output=True, check=False)
        subprocess.run(["git", "config", "user.email", "d@e.com"], cwd=sr, capture_output=True, check=False)
        subprocess.run(["git", "config", "user.name", "D"], cwd=sr, capture_output=True, check=False)
        subprocess.run(["git", "add", ".env.example"], cwd=sr, capture_output=True, check=False)
        env_old = {"GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z", "GIT_AUTHOR_DATE": "2020-01-01T00:00:00Z"}
        import os
        e = os.environ.copy()
        e.update(env_old)
        subprocess.run(["git", "commit", "-m", "old key"], cwd=sr, env=e, capture_output=True, check=False)
        rot_out = root / "rot.json"
        pr = _run(["secrets", "--repo", str(sr), "--max-secret-age", "30", "--out", str(rot_out)])
        assert pr.returncode == 0
        assert "SEC-ROTATE-001" in {f["rule_id"] for f in json.loads(rot_out.read_text(encoding="utf-8"))["findings"]}
        print("PASS: #72 secret rotation age checker (--max-secret-age)")

        # 5. #73 Submodule auditor & #75 cross-ecosystem dependency confusion check
        dr = root / "dep_hyg"
        dr.mkdir()
        (dr / ".gitmodules").write_text('[submodule "lib"]\n  url = http://insecure.example/lib.git\n  branch = main\n', encoding="utf-8")
        (dr / "requirements.txt").write_text("acme-internal-sdk==1.0.0\n", encoding="utf-8")
        al = root / "allowlist.json"
        al.write_text(json.dumps({"internal_packages": ["acme-internal-sdk"]}), encoding="utf-8")
        dp_out = root / "deps.json"
        pd = _run(["deps", "--repo", str(dr), "--audit-submodules", "--internal-allowlist", str(al), "--out", str(dp_out), "--fail-on", "critical"])
        assert pd.returncode == 2
        drids = {f["rule_id"] for f in json.loads(dp_out.read_text(encoding="utf-8"))["findings"]}
        assert {"SUBMOD-HTTP-001", "SUBMOD-UNPIN-001", "DEP-CONFUSION-001"} <= drids, drids
        print("PASS: #73 submodule auditor & #75 dependency confusion check")

        # 6. #76 LSP server stdio handshake + diagnostics + code actions
        lsp_in = (
            _lsp_msg({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + _lsp_msg({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": "file:///tmp/demo.py", "languageId": "python", "version": 1, "text": "import subprocess\nsubprocess.run(cmd, shell=True)\n"}},
            })
            + _lsp_msg({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "textDocument/codeAction",
                "params": {"context": {"diagnostics": [{"code": "WEB-CMD-001"}]}},
            })
            + _lsp_msg({"jsonrpc": "2.0", "id": 3, "method": "shutdown"})
            + _lsp_msg({"jsonrpc": "2.0", "method": "exit"})
        )
        plsp = _run(["lsp"], input_bytes=lsp_in)
        assert plsp.returncode == 0, plsp.stderr.decode("utf-8", "replace")
        raw_out = plsp.stdout.decode("utf-8", "replace")
        assert "publishDiagnostics" in raw_out and "WEB-CMD-001" in raw_out and "Suppress WEB-CMD-001" in raw_out
        print("PASS: #76 appsec lsp emits inline diagnostics and code actions")

        # 7. #77 GitLab / Bitbucket / Azure DevOps templates
        for tgt, fname in (("gitlab", ".gitlab-ci.yml"), ("bitbucket", "bitbucket-pipelines.yml"), ("azdo", "azure-pipelines.yml")):
            od = root / f"ci_{tgt}"
            p_ci = _run(["init", "--target", tgt, "--out", str(od), "--write"])
            assert p_ci.returncode == 0 and (od / fname).is_file(), (tgt, p_ci.stderr)
        print("PASS: #77 CI templates generated (gitlab, bitbucket, azdo)")

        # 8. #78 Ratchet mode (--max-findings)
        assert _run(["scan", "--repo", str(r_repo), "--packs", "web_api,systems_go_rust", "--max-findings", "100", "--out", str(root / "rat1.json")]).returncode == 0
        assert _run(["scan", "--repo", str(r_repo), "--packs", "web_api,systems_go_rust", "--max-findings", "1", "--out", str(root / "rat2.json")]).returncode == 2
        print("PASS: #78 ratchet mode (--max-findings)")

        # 9. #79 Cross-repo aggregator (appsec aggregate)
        s_a = root / "repo_a.sarif"
        s_b = root / "repo_b.sarif"
        s_a.write_text(json.dumps({"runs": [{"results": [{"level": "error"}]}]}), encoding="utf-8")
        s_b.write_text(json.dumps({"runs": [{"results": []}]}), encoding="utf-8")
        p_agg = _run(["aggregate", "--inputs", str(s_a), str(s_b), "--format", "csv"])
        assert p_agg.returncode == 0 and "repo_b,100,0" in p_agg.stdout.decode("utf-8", "replace")
        print("PASS: #79 appsec aggregate emits multi-repo leaderboard")

        # 10. #80 Rule debugger (appsec explain)
        p_ex = _run(["explain", "WEB-SSTI-001", "--json"])
        assert p_ex.returncode == 0
        ex = json.loads(p_ex.stdout.decode("utf-8", "replace"))
        assert ex["cwe"] == "CWE-1336" and ex["repro_snippet"], ex
        print("PASS: #80 appsec explain prints regex, CWE, guard, and repro snippet")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

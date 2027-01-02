#!/usr/bin/env python3
"""Eval suite covering all 20 features added in v3.3 expansion."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APPSEC = REPO_ROOT / "appsec.py"


def _run(args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(APPSEC), *args],
        cwd=REPO_ROOT,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        env=env,
        check=False,
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="appsec-v33-eval-") as tmp:
        root = Path(tmp)

        # 1. Taint benchmark harness (Python, JS/TS, Go, Rust, Java) — covers #1, #2, #3, #5, #8
        tb_out = root / "taint_bench.json"
        p_tb = _run(["benchmark", "--engine", "taint", "--show-langs", "--min-precision", "1.0", "--min-recall", "1.0", "--out", str(tb_out)])
        assert p_tb.returncode == 0, p_tb.stdout + p_tb.stderr
        tb = json.loads(tb_out.read_text(encoding="utf-8"))
        assert tb["overall"]["precision"] == 1.0 and tb["overall"]["recall"] == 1.0
        assert {"python", "js_ts", "go", "rust", "java"} <= set(tb["by_lang"].keys()), tb["by_lang"]
        print(f"PASS: taint-benchmark ({tb['cases_run']} cases, 5 langs, P=1.0, R=1.0)")

        # 2. Vulnerable-app recall benchmark helper — covers #4
        vapp = root / "vuln_app"
        vapp.mkdir()
        (vapp / "app.py").write_text(
            "import os, subprocess\n"
            "def route(request):\n"
            "    cmd = request.args['cmd']\n"
            "    subprocess.run(cmd, shell=True)\n"
            "    cur.execute(f'SELECT * FROM t WHERE x={cmd}')\n",
            encoding="utf-8",
        )
        rb_out = root / "recall.json"
        p_rb = _run(["benchmark", "--repo", str(vapp), "--expected-cwes", "CWE-78,CWE-89", "--out", str(rb_out)])
        assert p_rb.returncode == 0, p_rb.stdout + p_rb.stderr
        rb = json.loads(rb_out.read_text(encoding="utf-8"))
        assert rb["cwe_recall"] == 1.0, rb
        print(f"PASS: recall benchmark (recall={rb['cwe_recall']}, merged={rb['merged_findings']})")

        # 3. Go & C/C++ AST/context filtering — covers #6
        ctx = root / "go_c_ctx"
        ctx.mkdir()
        (ctx / "ok.go").write_text(
            'package main\nimport ("os"; "path/filepath")\n'
            'func ok(base string) { _ = filepath.Join(base, "sub", "cfg.yml"); os.Open("static.txt") }\n',
            encoding="utf-8",
        )
        (ctx / "ok.c").write_text(
            '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n'
            'void f(char *dst, const char *src, char *buf) {\n'
            '  snprintf(buf, 64, (const char *)"%s", src);\n'
            '  system("echo ok");\n'
            '  sscanf(src, "%63s", dst);\n'
            '  void *p = malloc(sizeof(int) * 4); (void)p;\n'
            '  int eq = memcmp(dst, src, 4); (void)eq;\n'
            '}\n',
            encoding="utf-8",
        )
        ctx_out = root / "ctx.json"
        p_ctx = _run(["scan", "--repo", str(ctx), "--packs", "systems_go_rust,c_ffi_memory", "--out", str(ctx_out)])
        assert p_ctx.returncode == 0, p_ctx.stderr
        ctx_hits = json.loads(ctx_out.read_text(encoding="utf-8"))["candidates"]
        assert ctx_hits == [], f"Expected 0 FPs on safe Go/C snippets, got: {ctx_hits}"
        print("PASS: Go & C/C++ AST/context filtering yields 0 FPs on safe static/cast/bounded calls")

        # 4. De-dup overlapping scan + taint hits + appsec audit + SARIF/HTML + attestation — covers #7, #9, #13, #20
        audit_repo = root / "audit_repo"
        (audit_repo / ".github" / "workflows").mkdir(parents=True)
        (audit_repo / "app.py").write_text(
            "import subprocess\n"
            "def h(request):\n"
            "    cmd = request.args['cmd']\n"
            "    subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        (audit_repo / "secrets.env").write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7REALKEY\n", encoding="utf-8")
        (audit_repo / ".github" / "workflows" / "ci.yml").write_text(
            "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
            encoding="utf-8",
        )
        sarif_out = root / "audit.sarif"
        html_out = root / "audit.html"
        json_out = root / "audit.json"
        attest_out = root / "audit.attest.json"
        env = os.environ.copy()
        env["APPSEC_TEST_HMAC_KEY"] = "unit-test-signing-key"

        pa_s = _run([
            "audit", "--repo", str(audit_repo), "--format", "sarif",
            "--out", str(sarif_out), "--attest", str(attest_out),
            "--hmac-key-env", "APPSEC_TEST_HMAC_KEY", "--fail-on", "high",
        ], env=env)
        assert pa_s.returncode == 2, pa_s.stdout + pa_s.stderr
        assert "ATTESTED:" in pa_s.stdout, pa_s.stdout
        sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert sarif_data["version"] == "2.1.0" and len(sarif_data["runs"][0]["results"]) >= 3

        pa_j = _run(["audit", "--repo", str(audit_repo), "--format", "json", "--out", str(json_out)])
        assert pa_j.returncode == 0, pa_j.stderr
        jdata = json.loads(json_out.read_text(encoding="utf-8"))
        assert jdata["deduped_count"] >= 1, f"Expected scan+taint CWE-78 overlap to dedupe: {jdata}"

        pa_h = _run(["audit", "--repo", str(audit_repo), "--format", "html", "--out", str(html_out)])
        assert pa_h.returncode == 0, pa_h.stderr
        htext = html_out.read_text(encoding="utf-8")
        assert "data-sev=" in htext and "Remediation:" in htext and "https://" not in htext

        pv_ok = _run([
            "attest", "verify", "--manifest", str(attest_out),
            "--require-checks", "scan,taint,secrets,workflows",
            "--hmac-key-env", "APPSEC_TEST_HMAC_KEY",
        ], env=env)
        assert pv_ok.returncode == 0, pv_ok.stdout + pv_ok.stderr

        # Tamper report -> verify must exit 2
        sarif_out.write_text(sarif_out.read_text(encoding="utf-8") + " ", encoding="utf-8")
        pv_bad = _run(["attest", "verify", "--manifest", str(attest_out), "--hmac-key-env", "APPSEC_TEST_HMAC_KEY"], env=env)
        assert pv_bad.returncode == 2 and "report_sha256 mismatch" in pv_bad.stderr
        print("PASS: appsec audit (SARIF/JSON/HTML), scan+taint dedupe, HMAC attestation & tamper check")

        # 5. Autofix --check, --only/--rule, JS/HTML/Go transforms — covers #10, #11, #12
        af_repo = root / "af_web"
        af_repo.mkdir()
        (af_repo / "server.js").write_text(
            "const express = require('express');\n"
            "const app = express();\n"
            "el.innerHTML = userInput;\n",
            encoding="utf-8",
        )
        (af_repo / "page.html").write_text("<script>el.innerHTML = x;</script>\n", encoding="utf-8")
        (af_repo / "main.go").write_text(
            'package main\nimport ("net/http"; "time")\n'
            'func main() {\n'
            '  srv := &http.Server{\n'
            '    Addr: ":8080",\n'
            '  }\n'
            '  _ = srv\n'
            '  _ = time.Second\n'
            '}\n',
            encoding="utf-8",
        )
        (af_repo / "req.py").write_text("import requests\nr = requests.get(target_url)\n", encoding="utf-8")

        p_chk = _run(["autofix", "--repo", str(af_repo), "--check", "--only", "py:requests.timeout"])
        assert p_chk.returncode == 2 and "mode=check patches=1" in p_chk.stdout, p_chk.stdout + p_chk.stderr
        assert "timeout=30" not in (af_repo / "req.py").read_text(encoding="utf-8")

        p_none = _run(["autofix", "--repo", str(af_repo), "--check", "--only", "docker:non-root-user"])
        assert p_none.returncode == 0 and "patches=0" in p_none.stdout, p_none.stdout

        af_all = root / "af_all.json"
        p_ap = _run(["autofix", "--repo", str(af_repo), "--apply", "--out-json", str(af_all)])
        assert p_ap.returncode == 0, p_ap.stderr
        applied = {t for item in json.loads(af_all.read_text(encoding="utf-8"))["proposed"] for t in item["transforms"]}
        assert {"js:security-headers", "js:innerHTML-to-textContent", "go:http-server-timeouts", "py:requests.timeout"} <= applied, applied
        assert "res.setHeader('X-Content-Type-Options', 'nosniff')" in (af_repo / "server.js").read_text(encoding="utf-8")
        assert "ReadHeaderTimeout: 10 * time.Second" in (af_repo / "main.go").read_text(encoding="utf-8")
        # Idempotent check after apply -> exit 0
        p_idemp = _run(["autofix", "--repo", str(af_repo), "--check"])
        assert p_idemp.returncode == 0, p_idemp.stdout
        print("PASS: autofix --check, --only, JS/HTML/Go transforms, and idempotency verified")

        # 6. Baseline audit expiry & owner warnings — covers #14
        bl = root / "baseline.json"
        bl.write_text(json.dumps({
            "schema_version": "1.0",
            "entries": [
                {"fingerprint": "fp_v1:1", "rule_id": "R1", "file": "a.py", "line": 1, "owner": "sec", "reason": "temp", "expires_at": "2027-01-10"},
                {"fingerprint": "fp_v1:2", "rule_id": "R2", "file": "b.py", "line": 2, "owner": "", "reason": "", "expires_at": "2026-12-01"},
            ],
        }), encoding="utf-8")
        p_ba = _run(["baseline", "audit", "--baseline", str(bl), "--as-of", "2027-01-01", "--warn-days", "30", "--json", "--fail-on-expired"])
        assert p_ba.returncode == 2, p_ba.stdout + p_ba.stderr
        ba = json.loads(p_ba.stdout)
        assert ba["summary"]["expiring_soon"] == 1 and ba["summary"]["expired"] == 1
        assert ba["summary"]["missing_owner"] == 1 and ba["summary"]["missing_reason"] == 1
        print("PASS: appsec baseline audit reports days-to-expiry, owners, reasons, and expiry exits")

        # 7. Smart .appsec.toml generator — covers #15
        pol_repo = root / "pol_repo"
        (pol_repo / "node_modules").mkdir(parents=True)
        (pol_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        (pol_repo / "index.js").write_text("console.log(1)\n", encoding="utf-8")
        p_pol = _run(["init", "--target", "policy", "--repo", str(pol_repo), "--out", str(pol_repo), "--write"])
        assert p_pol.returncode == 0, p_pol.stderr
        pol_file = pol_repo / ".appsec.toml"
        assert pol_file.is_file()
        pol_txt = pol_file.read_text(encoding="utf-8")
        assert "node_modules/**" in pol_txt and "python" in pol_txt and "js_ts" in pol_txt
        p_pc = _run(["policy-check", "--policy", str(pol_file)])
        assert p_pc.returncode == 0, p_pc.stderr
        print("PASS: appsec init --target policy generates valid tailored .appsec.toml")

        # 8. Parallel --jobs, .appsec-cache/, --max-file-bytes, --timings — covers #16, #17, #18
        perf_repo = root / "perf_repo"
        perf_repo.mkdir()
        for i in range(6):
            (perf_repo / f"m{i}.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
        (perf_repo / "huge.py").write_text("x = 'a' * 10\n" * 500, encoding="utf-8")

        out_p1 = root / "p1.json"
        out_p2 = root / "p2.json"
        p_c1 = _run(["scan", "--repo", str(perf_repo), "--packs", "web_api", "--jobs", "2", "--cache", "--max-file-bytes", "2000", "--timings", "--out", str(out_p1)])
        assert p_c1.returncode == 0 and "TIMINGS:" in p_c1.stdout, p_c1.stdout + p_c1.stderr
        assert (perf_repo / ".appsec-cache" / "scan-cache.json").is_file()
        t1 = json.loads(out_p1.read_text(encoding="utf-8"))["timings"]
        assert t1["skipped_oversized_count"] == 1 and t1["cache_hits"] == 0 and t1["cache_misses"] == 6, t1

        p_c2 = _run(["scan", "--repo", str(perf_repo), "--packs", "web_api", "--jobs", "2", "--cache", "--max-file-bytes", "2000", "--timings", "--out", str(out_p2)])
        assert p_c2.returncode == 0, p_c2.stderr
        d1 = json.loads(out_p1.read_text(encoding="utf-8"))
        d2 = json.loads(out_p2.read_text(encoding="utf-8"))
        assert d2["timings"]["cache_hits"] == 6 and d2["timings"]["cache_misses"] == 0, d2["timings"]
        assert d1["candidate_count"] == d2["candidate_count"] == 6
        print("PASS: parallel --jobs, .appsec-cache/ hits, --max-file-bytes skip, and --timings telemetry")

        # 9. Offline CVE/advisory DB hook — covers #19
        dep_repo = root / "dep_repo"
        dep_repo.mkdir()
        (dep_repo / "requirements.txt").write_text("requests==2.28.0\nflask==1.0.0\n", encoding="utf-8")
        (dep_repo / "main.py").write_text("import requests\nrequests.get('https://example.com')\n", encoding="utf-8")
        adv_db = root / "osv_snapshot.json"
        adv_db.write_text(json.dumps({
            "vulns": [
                {
                    "id": "CVE-2024-35195",
                    "summary": "Requests verify=False leak",
                    "database_specific": {"severity": "high"},
                    "affected": [{
                        "package": {"ecosystem": "PyPI", "name": "requests"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
                    }],
                },
                {
                    "id": "CVE-2019-1010083",
                    "summary": "Flask DoS",
                    "database_specific": {"severity": "medium"},
                    "affected": [{
                        "package": {"ecosystem": "PyPI", "name": "flask"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}],
                    }],
                },
            ]
        }), encoding="utf-8")
        reach_out = root / "reach.json"
        vex_out = root / "reach.vex.json"
        p_adv = _run(["reachability", "--repo", str(dep_repo), "--advisory-db", str(adv_db), "--out", str(reach_out), "--emit-vex", str(vex_out), "--fail-on-cve"])
        assert p_adv.returncode == 2, p_adv.stdout + p_adv.stderr
        rrep = json.loads(reach_out.read_text(encoding="utf-8"))
        assert rrep["summary"]["reachable_cves"] == 1 and rrep["summary"]["suppressed_unreachable_cves"] == 1, rrep["summary"]
        vex = json.loads(vex_out.read_text(encoding="utf-8"))
        vex_ids = {v["id"] for v in vex["vulnerabilities"]}
        assert {"CVE-2024-35195", "CVE-2019-1010083"} <= vex_ids, vex_ids
        print("PASS: offline --advisory-db maps reachable deps to exact CVEs and emits VEX entries")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

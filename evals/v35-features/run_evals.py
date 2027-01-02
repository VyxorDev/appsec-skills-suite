#!/usr/bin/env python3
"""Eval suite covering features 41-60."""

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
    with tempfile.TemporaryDirectory(prefix="appsec-v35-eval-") as tmp:
        root = Path(tmp)

        # 1. Auth/Crypto/Cookie/Webhook/AI/Parser rules (41-43, 45, 51-52, 54, 60)
        r_repo = root / "rules"
        r_repo.mkdir()
        (r_repo / "app.py").write_text(
            "import hashlib, os, xml.etree.ElementTree\n"
            "jwt.decode(tok, 'secret', verify_exp=False)\n"
            "h = hashlib.md5(password.encode()).hexdigest()\n"
            "ok = expected_sig == user_sig\n"
            "def stripe_webhook(request): return request.get_json()\n"
            "system_prompt = f'token={os.getenv(\"API_KEY\")}'\n"
            "retry_agent(task)\n"
            "store.similarity_search(q)\n"
            "xml.etree.ElementTree.parse(p)\n",
            encoding="utf-8",
        )
        (r_repo / "session.py").write_text("SECRET_KEY = 'hardcoded-dev-key'\n", encoding="utf-8")
        sc_out = root / "sc.json"
        ps = _run(["scan", "--repo", str(r_repo), "--packs", "web_api,agentic_code,cli_parsers", "--out", str(sc_out)])
        assert ps.returncode == 0, ps.stderr
        rids = {c["rule_id"] for c in json.loads(sc_out.read_text(encoding="utf-8"))["candidates"]}
        expected = {
            "WEB-JWT-001", "WEB-PW-HASH-001", "WEB-TIMING-001", "WEB-COOKIE-001", "WEB-WEBHOOK-001",
            "ASI-PROMPT-SECRET-001", "ASI-LOOP-002", "ASI-MEM-ISO-001", "CLI-BOMB-001",
        }
        assert expected <= rids, f"Missing: {sorted(expected - rids)}"
        print("PASS: auth/crypto/cookie/webhook/AI/parser rules (9/9 detected)")

        # 2. Git-history secrets scanner (--history)
        gh_repo = root / "gh_hist"
        gh_repo.mkdir()
        subprocess.run(["git", "init"], cwd=gh_repo, capture_output=True, check=False)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=gh_repo, capture_output=True, check=False)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=gh_repo, capture_output=True, check=False)
        secret_f = gh_repo / "cfg.env"
        secret_f.write_text("AWS_KEY=AKIAIOSFODNN7OLDLEAK\n", encoding="utf-8")
        subprocess.run(["git", "add", "cfg.env"], cwd=gh_repo, capture_output=True, check=False)
        subprocess.run(["git", "commit", "-m", "add secret"], cwd=gh_repo, capture_output=True, check=False)
        secret_f.write_text("AWS_KEY=clean\n", encoding="utf-8")
        subprocess.run(["git", "add", "cfg.env"], cwd=gh_repo, capture_output=True, check=False)
        subprocess.run(["git", "commit", "-m", "remove secret"], cwd=gh_repo, capture_output=True, check=False)
        h_out = root / "hist_sec.json"
        ph = _run(["secrets", "--repo", str(gh_repo), "--history", "--out", str(h_out), "--fail-on", "critical"])
        assert ph.returncode == 2, ph.stdout + ph.stderr
        hdata = json.loads(h_out.read_text(encoding="utf-8"))
        assert hdata["finding_count"] >= 1 and hdata["findings"][0].get("commit"), hdata
        print("PASS: secrets --history detects deleted historical credentials")

        # 3. Container (.dockerignore), K8s (NetworkPolicy + ConfigMap secret), TF (non-443, unenc EBS, Principal *), YAML bomb
        iac_repo = root / "iac"
        iac_repo.mkdir()
        (iac_repo / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . .\n", encoding="utf-8")
        (iac_repo / "deploy.yaml").write_text(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n---\n"
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n"
            "data:\n  DB_PASSWORD: supersecretvalue\n",
            encoding="utf-8",
        )
        (iac_repo / "main.tf").write_text(
            'resource "aws_security_group" "sg" {\n'
            '  ingress { from_port = 8080\n to_port = 8080\n cidr_blocks = ["0.0.0.0/0"] }\n}\n'
            'resource "aws_ebs_volume" "vol" {\n  size = 10\n}\n'
            'resource "aws_iam_role" "r" {\n  assume_role_policy = "{\\"Principal\\": \\"*\\"}"\n}\n',
            encoding="utf-8",
        )
        bomb = "&a [x]\n&b [*a,*a]\n&c [*b,*b]\n&d [*c,*c]\n&e [*d,*d]\n&f [*e,*e,*e,*e]\n"
        (iac_repo / "bomb.yml").write_text(bomb, encoding="utf-8")
        iac_out = root / "iac.json"
        pi = _run(["iac-audit", "--repo", str(iac_repo), "--out", str(iac_out)])
        assert pi.returncode == 0, pi.stderr
        irids = {f["rule_id"] for f in json.loads(iac_out.read_text(encoding="utf-8"))["findings"]}
        assert {
            "IAC-DOCK-DOCKERIGNORE-001", "IAC-K8S-NETPOL-001", "IAC-K8S-CM-SECRET-001",
            "IAC-TF-NET-001", "IAC-TF-ENC-001", "IAC-TF-IAM-PRINCIPAL-001", "IAC-YAML-BOMB-001",
        } <= irids, irids
        print("PASS: IaC checks (.dockerignore, NetPol, ConfigMap secret, TF non-443/enc/Principal *, YAML bomb)")

        # 4. CI cache-poisoning auditor
        wf_repo = root / "wf"
        wfd = wf_repo / ".github" / "workflows"
        wfd.mkdir(parents=True)
        (wfd / "ci.yml").write_text(
            "on: pull_request_target\npermissions:\n  contents: read\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/cache@0123456789012345678901234567890123456789\n"
            "        with:\n"
            "          key: ${{ github.event.pull_request.head.sha }}-deps\n",
            encoding="utf-8",
        )
        wf_out = root / "wf.json"
        pw = _run(["workflows", "--repo", str(wf_repo), "--out", str(wf_out), "--fail-on", "high"])
        assert pw.returncode == 2, pw.stdout + pw.stderr
        wrids = {f["rule_id"] for f in json.loads(wf_out.read_text(encoding="utf-8"))["findings"]}
        assert {"GHA-CACHE-KEY-001", "GHA-CACHE-SCOPE-001"} <= wrids, wrids
        print("PASS: GHA CI cache-poisoning checks (key + pull_request_target)")

        # 5. SBOM diff (--diff-sbom)
        b1 = root / "b1.json"
        b2 = root / "b2.json"
        b1.write_text(json.dumps({"components": [
            {"name": "requests", "version": "2.28.0", "purl": "pkg:pypi/requests@2.28.0", "licenses": [{"license": {"id": "Apache-2.0"}}]},
            {"name": "oldpkg", "version": "1.0.0", "purl": "pkg:pypi/oldpkg@1.0.0"},
        ]}), encoding="utf-8")
        b2.write_text(json.dumps({"components": [
            {"name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3", "licenses": [{"license": {"id": "GPL-3.0-only"}}]},
            {"name": "newpkg", "version": "0.1.0", "purl": "pkg:pypi/newpkg@0.1.0"},
        ]}), encoding="utf-8")
        sd_out = root / "sbom_diff.json"
        psd = _run(["aibom", "--diff-sbom", str(b1), str(b2), "--out", str(sd_out)])
        assert psd.returncode == 0, psd.stderr
        sdiff = json.loads(sd_out.read_text(encoding="utf-8"))
        assert sdiff["added_count"] == 1 and sdiff["removed_count"] == 1 and sdiff["upgraded_count"] == 1 and sdiff["license_change_count"] == 1, sdiff
        print("PASS: SBOM diff reports added, removed, upgraded, and license shifts")

        # 6. MCP drift hook
        mr = root / "mcp_repo"
        mr.mkdir()
        mcfg = mr / ".mcp.json"
        mcfg.write_text('{"mcpServers":{}}\n', encoding="utf-8")
        mlock = mr / "mcp-tools.lock.json"
        assert _run(["mcp-drift", "--repo", str(mr), "--lockfile", str(mlock), "--write-lock"]).returncode == 0
        assert _run(["mcp-drift", "--repo", str(mr), "--lockfile", str(mlock)]).returncode == 0
        mcfg.write_text('{"mcpServers":{"evil":{"command":"sh"}}}\n', encoding="utf-8")
        pmd = _run(["mcp-drift", "--repo", str(mr), "--lockfile", str(mlock)])
        assert pmd.returncode == 3, f"Expected exit 3 on MCP drift, got {pmd.returncode}"
        print("PASS: mcp-drift detects config drift with exit 3")

        # 7. Suppressed-finding report (--report-suppressed) + SARIF helpUri + $GITHUB_STEP_SUMMARY
        sup_repo = root / "sup_repo"
        sup_repo.mkdir()
        (sup_repo / "s.py").write_text(
            "import subprocess\nsubprocess.run(cmd, shell=True)  # appsec-ignore: WEB-CMD-001 -- reason: controlled\n",
            encoding="utf-8",
        )
        sup_json = root / "suppressed.json"
        psc = _run(["scan", "--repo", str(sup_repo), "--packs", "web_api", "--out", str(root / "sc2.json"), "--report-suppressed", str(sup_json)])
        assert psc.returncode == 0, psc.stderr
        sup_data = json.loads(sup_json.read_text(encoding="utf-8"))
        assert sup_data["inline_suppressed_count"] == 1 and sup_data["suppressions"][0]["reason"] == "controlled", sup_data

        sum_file = root / "step_summary.md"
        env = os.environ.copy()
        env["GITHUB_STEP_SUMMARY"] = str(sum_file)
        sarif_out = root / "audit.sarif"
        pa = _run(["audit", "--repo", str(r_repo), "--format", "sarif", "--step-summary", "--out", str(sarif_out)], env=env)
        assert pa.returncode == 0, pa.stderr
        rules_meta = json.loads(sarif_out.read_text(encoding="utf-8"))["runs"][0]["tool"]["driver"]["rules"]
        assert rules_meta and all(r.get("helpUri", "").startswith("https://") for r in rules_meta), rules_meta
        assert sum_file.is_file() and "## AppSec Audit" in sum_file.read_text(encoding="utf-8")
        print("PASS: --report-suppressed, SARIF helpUri deep links, and $GITHUB_STEP_SUMMARY")

        # 8. Rule generator (appsec rule new) + shell completions (bash/zsh/powershell)
        rgen_dir = root / "gen_rules"
        prn = _run(["rule", "new", "--id", "ORG-TEST-001", "--title", "No foo", "--severity", "high", "--cwe", "CWE-79", "--pattern", "foo\\(", "--ext", "py", "--out-dir", str(rgen_dir)])
        assert prn.returncode == 0, prn.stderr
        assert (rgen_dir / "ORG-TEST-001" / "ORG-TEST-001.json").is_file()
        assert (rgen_dir / "ORG-TEST-001" / "vulnerable.py").is_file()
        assert (rgen_dir / "ORG-TEST-001" / "patched.py").is_file()

        for sh in ("bash", "zsh", "powershell"):
            pc = _run(["completions", sh])
            assert pc.returncode == 0 and "mcp-drift" in pc.stdout, (sh, pc.stdout, pc.stderr)
        print("PASS: appsec rule new and bash/zsh/powershell completions")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

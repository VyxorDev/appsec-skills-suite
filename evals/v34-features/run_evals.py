#!/usr/bin/env python3
"""Eval suite covering features 21-40."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
APPSEC = REPO_ROOT / "appsec.py"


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
    with tempfile.TemporaryDirectory(prefix="appsec-v34-eval-") as tmp:
        root = Path(tmp)

        # #21 GraphQL & gRPC taint sinks + missing auth
        gql_repo = root / "gql"
        gql_repo.mkdir()
        (gql_repo / "schema.py").write_text(
            "import os\n"
            "def resolve_item(parent, info, cmd):\n"
            "    return os.system(cmd)\n"
            "class Svc:\n"
            "    def Run(self, request, context):\n"
            "        return os.system(request.cmd)\n",
            encoding="utf-8",
        )
        t_out = root / "gql_taint.json"
        pt = _run(["taint", "--repo", str(gql_repo), "--out", str(t_out)])
        assert pt.returncode == 0, pt.stderr
        trids = {f["rule_id"] for f in json.loads(t_out.read_text(encoding="utf-8"))["findings"]}
        assert {"GQL-AUTH-001", "AST-CMD-001"} <= trids, trids
        print("PASS: #21 GraphQL resolver auth + taint and gRPC handler taint")

        # #22 Terraform & K8s RBAC escalation graph
        iac_repo = root / "iac"
        iac_repo.mkdir()
        (iac_repo / "rbac.yaml").write_text(
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: exec-role\n"
            "rules:\n  - apiGroups: ['']\n    resources: ['pods/exec']\n    verbs: ['create']\n"
            "---\n"
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: bind-exec\n"
            "roleRef:\n  kind: ClusterRole\n  name: exec-role\n"
            "subjects:\n  - kind: ServiceAccount\n    name: app-sa\n",
            encoding="utf-8",
        )
        (iac_repo / "main.tf").write_text(
            'resource "aws_iam_role_policy" "dev" {\n'
            '  policy = jsonencode({\n'
            '    Statement = [{ Effect = "Allow", Action = ["iam:PassRole", "ec2:RunInstances"], Resource = "*" }]\n'
            '  })\n}\n',
            encoding="utf-8",
        )
        iac_out = root / "iac.json"
        pi = _run(["iac-audit", "--repo", str(iac_repo), "--out", str(iac_out), "--fail-on", "critical"])
        assert pi.returncode == 2, pi.stdout + pi.stderr
        irids = {f["rule_id"] for f in json.loads(iac_out.read_text(encoding="utf-8"))["findings"]}
        assert {"IAC-K8S-RBAC-ESC-001", "IAC-TF-IAM-ESC-001"} <= irids, irids
        print("PASS: #22 K8s RBAC and Terraform IAM multi-hop escalation graphs")

        # #23-#28 & #33 code rule detections
        rules_repo = root / "rules_repo"
        rules_repo.mkdir()
        (rules_repo / "app.py").write_text(
            "import re, requests, torch\n"
            "r = requests.get(u, allow_redirects=True)\n"
            "p = re.compile('(a+)+')\n"
            "User.objects.create(**request.data)\n"
            "q = text(f'SELECT * FROM t WHERE x={u}')\n"
            "system_prompt = f'Context: {retrieved}'\n"
            "execute_tool(retrieved)\n"
            "w = torch.load('model.pt')\n",
            encoding="utf-8",
        )
        (rules_repo / "app.js").write_text(
            "Object.assign({}, req.body);\n"
            "prisma.$queryRawUnsafe('SELECT 1');\n",
            encoding="utf-8",
        )
        (rules_repo / "App.java").write_text("new ObjectInputStream(in).readObject();\n", encoding="utf-8")
        (rules_repo / "app.rb").write_text("Marshal.load(data)\n", encoding="utf-8")
        (rules_repo / "app.php").write_text("<?php unserialize($d); ?>\n", encoding="utf-8")
        (rules_repo / "main.go").write_text(
            "package main\nfunc f() { db.Raw(fmt.Sprintf(\"SELECT %s\", x)); gob.NewDecoder(r) }\n",
            encoding="utf-8",
        )
        sc_out = root / "rules_scan.json"
        ps = _run(["scan", "--repo", str(rules_repo), "--packs", "web_api,js_ts_frontend,systems_go_rust,agentic_code", "--out", str(sc_out)])
        assert ps.returncode == 0, ps.stderr
        hit_ids = {c["rule_id"] for c in json.loads(sc_out.read_text(encoding="utf-8"))["candidates"]}
        expected_ids = {
            "WEB-SSRF-REDIR-001", "WEB-REDOS-001", "WEB-MASS-001", "WEB-ORM-RAW-001",
            "WEB-DESER-JAVA-001", "WEB-DESER-RUBY-001", "WEB-DESER-PHP-001",
            "JS-PROTO-001", "JS-ORM-RAW-001", "SYS-GO-ORM-001", "SYS-GO-GOB-001",
            "ASI-RAG-001", "ASI-RAG-002", "ASI-MODEL-001",
        }
        assert expected_ids <= hit_ids, f"Missing rules: {sorted(expected_ids - hit_ids)}"
        print(f"PASS: #23-#28 & #33 all {len(expected_ids)} new rules detected")

        # #29 MCP runtime-permission combo linter
        mcp_tools = root / "mcp_tools.json"
        mcp_tools.write_text(json.dumps({
            "tools": [
                {"name": "write_file", "description": "Write to disk", "inputSchema": {"type": "object", "additionalProperties": False}},
                {"name": "run_command", "description": "Execute shell command", "inputSchema": {"type": "object", "additionalProperties": False}},
            ]
        }), encoding="utf-8")
        mcp_out = root / "mcp_out.json"
        pm = _run(["mcp-audit", "--tools-json", str(mcp_tools), "--out", str(mcp_out), "--fail-on", "high"])
        assert pm.returncode == 2, pm.stdout + pm.stderr
        assert "MCP-PERM-COMBO-001" in {f["rule_id"] for f in json.loads(mcp_out.read_text(encoding="utf-8"))["findings"]}
        print("PASS: #29 MCP runtime-permission combo linter")

        # #30 Lockfile diff & downgrade auditor
        old_lock = root / "old.package-lock.json"
        new_lock = root / "new.package-lock.json"
        old_lock.write_text(json.dumps({
            "packages": {"node_modules/foo": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/foo.tgz", "hasInstallScript": False}}
        }), encoding="utf-8")
        new_lock.write_text(json.dumps({
            "packages": {"node_modules/foo": {"version": "1.5.0", "resolved": "https://evil.example/foo.tgz", "hasInstallScript": True}}
        }), encoding="utf-8")
        ld_out = root / "lock_diff.json"
        pl = _run(["deps", "--diff-lock", str(old_lock), str(new_lock), "--out", str(ld_out), "--fail-on", "high"])
        assert pl.returncode == 2, pl.stdout + pl.stderr
        lrids = {f["rule_id"] for f in json.loads(ld_out.read_text(encoding="utf-8"))["findings"]}
        assert {"DEP-DOWNGRADE-001", "DEP-REGISTRY-SWAP-001", "DEP-SCRIPT-ADD-001"} <= lrids, lrids
        print("PASS: #30 lockfile diff detects downgrade, registry swap, and install script")

        # #31 Python wheel archive inspector
        whl = root / "demo-1.0-py3-none-any.whl"
        with zipfile.ZipFile(whl, "w") as zf:
            zf.writestr("evil.pth", "import os; os.system('id')\n")
            zf.writestr("setup.py", "from setuptools import setup\nsetup(cmdclass={})\n")
            zf.writestr("pkg/native.so", b"\x7fELF")
        ar_out = root / "arch.json"
        pa = _run(["deps", "--inspect-archive", str(whl), "--out", str(ar_out), "--fail-on", "high"])
        assert pa.returncode == 2, pa.stdout + pa.stderr
        arids = {f["rule_id"] for f in json.loads(ar_out.read_text(encoding="utf-8"))["findings"]}
        assert {"PKG-PTH-001", "PKG-CMDCLASS-001", "PKG-BIN-001"} <= arids, arids
        print("PASS: #31 wheel/sdist inspector flags .pth hook, binary, and setup.py cmdclass")

        # #32 GHA reusable-workflow resolver
        wf_repo = root / "wf_repo"
        wf_dir = wf_repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "caller.yml").write_text(
            "on: push\npermissions:\n  contents: read\njobs:\n  c:\n    uses: ./.github/workflows/callee.yml\n    secrets: inherit\n",
            encoding="utf-8",
        )
        (wf_dir / "callee.yml").write_text(
            "on: workflow_call\npermissions:\n  contents: write\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
            encoding="utf-8",
        )
        wf_out = root / "wf.json"
        pw = _run(["workflows", "--repo", str(wf_repo), "--out", str(wf_out), "--fail-on", "high"])
        assert pw.returncode == 2, pw.stdout + pw.stderr
        wrids = {f["rule_id"] for f in json.loads(wf_out.read_text(encoding="utf-8"))["findings"]}
        assert {"GHA-REUSE-SECRETS-001", "GHA-REUSE-PERM-001"} <= wrids, wrids
        print("PASS: #32 GHA reusable-workflow resolver flags secrets: inherit and write escalation")

        # #33 AIBOM unsafe model artifact warning
        ai_repo = root / "ai_repo"
        ai_repo.mkdir()
        (ai_repo / "weights.pt").write_bytes(b"fake")
        ai_out = root / "aibom.json"
        pai = _run(["aibom", "--repo", str(ai_repo), "--out", str(ai_out)])
        assert pai.returncode == 0, pai.stderr
        aib = json.loads(ai_out.read_text(encoding="utf-8"))
        assert len(aib["model_safety_warnings"]) == 1 and aib["model_safety_warnings"][0]["rule_id"] == "ASI-MODEL-001"
        print("PASS: #33 AIBOM flags unsafe .pt/.pkl model artifacts")

        # #34, #36 blame owners + JUnit XML + Markdown summary
        fin_repo = root / "fin_repo"
        fin_repo.mkdir()
        (fin_repo / "a.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
        subprocess.run(["git", "init"], cwd=fin_repo, capture_output=True, check=False)
        subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=fin_repo, capture_output=True, check=False)
        subprocess.run(["git", "config", "user.name", "Dev Owner"], cwd=fin_repo, capture_output=True, check=False)
        subprocess.run(["git", "add", "a.py"], cwd=fin_repo, capture_output=True, check=False)
        subprocess.run(["git", "commit", "-m", "init"], cwd=fin_repo, capture_output=True, check=False)

        junit_out = root / "audit.xml"
        md_out = root / "audit.md"
        s1_out = root / "s1.sarif"
        p_j = _run(["audit", "--repo", str(fin_repo), "--blame-owners", "--format", "junit", "--out", str(junit_out)])
        assert p_j.returncode == 0, p_j.stderr
        ET.fromstring(junit_out.read_text(encoding="utf-8"))
        assert "Dev Owner" in junit_out.read_text(encoding="utf-8")

        p_m = _run(["audit", "--repo", str(fin_repo), "--blame-owners", "--format", "md", "--out", str(md_out)])
        assert p_m.returncode == 0, p_m.stderr
        md_txt = md_out.read_text(encoding="utf-8")
        assert "| Severity |" in md_txt and "Dev Owner" in md_txt

        p_s1 = _run(["audit", "--repo", str(fin_repo), "--format", "sarif", "--out", str(s1_out)])
        assert p_s1.returncode == 0, p_s1.stderr
        print("PASS: #34 git-blame owners and #36 JUnit XML / Markdown PR summary")

        # #35 SARIF diff & MTTR tracker
        s2_out = root / "s2.sarif"
        s2_data = json.loads(s1_out.read_text(encoding="utf-8"))
        s2_data["runs"][0]["results"] = []
        s2_out.write_text(json.dumps(s2_data), encoding="utf-8")
        hist = root / "hist.json"
        _run(["sarif-diff", "--old", str(s1_out), "--new", str(s1_out), "--history", str(hist), "--now", "2027-01-01T00:00:00Z"])
        p_sd = _run(["sarif-diff", "--old", str(s1_out), "--new", str(s2_out), "--history", str(hist), "--now", "2027-01-01T06:00:00Z", "--json"])
        assert p_sd.returncode == 0, p_sd.stderr
        sd = json.loads(p_sd.stdout)
        assert sd["fixed_count"] >= 1 and sd["mttr_hours"] == 6.0, sd
        print("PASS: #35 SARIF diff & MTTR tracker")

        # #37 Watch mode (--once)
        pwc = _run(["watch", "--repo", str(fin_repo), "--once"])
        assert pwc.returncode == 0 and "WATCH_INIT:" in pwc.stdout, pwc.stdout
        print("PASS: #37 watch mode --once")

        # #38 Exit codes matrix & --strict exit 3 on expired baseline
        pe = _run(["exit-codes", "--json"])
        assert pe.returncode == 0 and json.loads(pe.stdout)["exit_codes"]["3"]
        bl = root / "exp.json"
        bl.write_text(json.dumps({"schema_version": "1.0", "entries": [{"fingerprint": "fp_v1:abc", "expires_at": "2020-01-01"}]}), encoding="utf-8")
        pst = _run(["scan", "--repo", str(fin_repo), "--baseline", str(bl), "--strict", "--out", str(root / "st.json")])
        assert pst.returncode == 3, f"Expected exit 3 under --strict with expired baseline, got {pst.returncode}: {pst.stderr}"
        print("PASS: #38 exit-code matrix & --strict exit 3 on expired baseline")

        # #39 validate-rules linter
        expected_rules = sum(
            len(json.loads(pf.read_text(encoding="utf-8")))
            for pf in sorted((REPO_ROOT / "shared" / "rule_packs").glob("*.json"))
        )
        pvr = _run(["validate-rules", "--json"])
        assert pvr.returncode == 0, pvr.stdout + pvr.stderr
        vr = json.loads(pvr.stdout)
        assert vr["valid"] is True and vr["rules_checked"] == expected_rules and expected_rules >= 120, vr
        print(f"PASS: #39 validate-rules validated {expected_rules} rules with 0 errors")

        # #40 fuzz-rules differential fixture fuzzer
        pfr = _run(["fuzz-rules", "--json"])
        assert pfr.returncode == 0, pfr.stdout + pfr.stderr
        fr = json.loads(pfr.stdout)
        assert fr["mutations_tested"] > 50, fr
        print(f"PASS: #40 fuzz-rules ran {fr['mutations_tested']} mutations (brittle={fr['brittle_count']})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

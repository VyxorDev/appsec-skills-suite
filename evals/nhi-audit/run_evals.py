#!/usr/bin/env python3
"""Eval suite #33: Non-Human Identity (NHI) Inventory & Over-Privilege Auditor."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_NHI = REPO_ROOT / "shared" / "audit_nhi.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-eval33-"))
    try:
        raw_secret = "ghp_SUPERSECRETTOKENVALUE1234567890ABCDEF"

        # Vulnerable repo across MCP, GHA, K8s, Dockerfile, and Terraform IAM
        bad = tmp / "bad"
        (bad / ".github" / "workflows").mkdir(parents=True)
        (bad / "k8s").mkdir(parents=True)
        (bad / "infra").mkdir(parents=True)

        (bad / "mcp.json").write_text(
            json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["@mcp/gh@1.0.0"], "env": {"GITHUB_TOKEN": raw_secret}}}}),
            encoding="utf-8",
        )
        (bad / ".github" / "workflows" / "deploy.yml").write_text(
            "name: deploy\n"
            "on: pull_request_target\n"
            "permissions: write-all\n"
            "jobs:\n"
            "  pub:\n"
            "    runs-on: ubuntu-latest\n"
            "    permissions:\n"
            "      id-token: write\n"
            "      contents: write\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n",
            encoding="utf-8",
        )
        (bad / "k8s" / "rbac.yaml").write_text(
            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app-sa\n"
            "---\n"
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: mega-role\n"
            "rules:\n  - apiGroups: [\"*\"]\n    resources: [\"*\"]\n    verbs: [\"*\"]\n",
            encoding="utf-8",
        )
        (bad / "infra" / "iam.tf").write_text(
            'resource "aws_iam_policy" "deploy_policy" {\n'
            '  policy = jsonencode({\n'
            '    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n'
            '  })\n'
            '}\n',
            encoding="utf-8",
        )
        # Also include JSON IAM policy statement
        (bad / "infra" / "policy.json").write_text(
            json.dumps({"Statement": [{"Sid": "WildAdmin", "Effect": "Allow", "Action": "*", "Resource": "*"}]}),
            encoding="utf-8",
        )

        out_json = tmp / "nhi_bad.json"
        p = _run([sys.executable, str(AUDIT_NHI), "--repo", str(bad), "--out", str(out_json), "--fail-on", "critical"])
        assert p.returncode == 2, f"Expected exit 2, got {p.returncode}: {p.stdout} {p.stderr}"
        raw_out = out_json.read_text(encoding="utf-8")
        assert raw_secret not in raw_out, "Raw secret leaked in NHI report!"

        report = json.loads(raw_out)
        rules = {f["rule_id"] for f in report["findings"]}
        for expected in ("NHI-PRIV-001", "NHI-LIFE-001", "NHI-OWNER-001", "NHI-SCOPE-001"):
            assert expected in rules, f"Missing {expected} in {sorted(rules)}"
        assert all(f["owasp_agentic"] == "ASI03" for f in report["findings"])
        assert report["summary"]["max_blast_radius"] >= 50

        # SARIF export check + zero secret leak
        sarif_out = tmp / "nhi.sarif"
        assert _run([sys.executable, str(AUDIT_NHI), "--repo", str(bad), "--out", str(sarif_out), "--format", "sarif"]).returncode == 0
        sarif_raw = sarif_out.read_text(encoding="utf-8")
        assert raw_secret not in sarif_raw, "Raw secret leaked in NHI SARIF!"
        sarif = json.loads(sarif_raw)
        assert sarif["version"] == "2.1.0"
        all_tags = {t for r in sarif["runs"][0]["tool"]["driver"]["rules"] for t in r["properties"]["tags"]}
        assert "owasp/agentic/ASI03" in all_tags

        # Clean least-privilege repo (0 findings!)
        good = tmp / "good"
        (good / ".github" / "workflows").mkdir(parents=True)
        (good / "k8s").mkdir(parents=True)
        (good / "infra").mkdir(parents=True)
        (good / ".github" / "CODEOWNERS").write_text(".github/ @security\n", encoding="utf-8")
        (good / "mcp.json").write_text(
            json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["@mcp/gh@1.0.0"], "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}}),
            encoding="utf-8",
        )
        (good / ".github" / "workflows" / "ci.yml").write_text(
            "name: ci\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n",
            encoding="utf-8",
        )
        (good / "k8s" / "sa.yaml").write_text(
            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: app-sa\n  labels:\n    app.kubernetes.io/managed-by: helm\nautomountServiceAccountToken: false\n",
            encoding="utf-8",
        )
        (good / "infra" / "policy.json").write_text(
            json.dumps({"owner": "platform", "Statement": [{"Sid": "ReadPrefix", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::my-bucket/prefix/*"}]}),
            encoding="utf-8",
        )
        good_out = tmp / "nhi_good.json"
        pg = _run([sys.executable, str(AUDIT_NHI), "--repo", str(good), "--out", str(good_out), "--fail-on", "low"])
        assert pg.returncode == 0, f"Unexpected FP on clean repo: {good_out.read_text(encoding='utf-8')}"
        assert json.loads(good_out.read_text(encoding="utf-8"))["finding_count"] == 0

        print("PASS: eval #33 NHI audit (MCP, GHA, K8s, IAM TF/JSON, blast-radius, ASI03 SARIF, zero secret leak, 0 FP clean)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

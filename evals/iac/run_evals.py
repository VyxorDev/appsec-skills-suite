#!/usr/bin/env python3
"""Eval suite for shared/audit_iac.py (Dockerfile, K8s/Compose, Terraform)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_IAC = REPO_ROOT / "shared" / "audit_iac.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-iac-"))
    try:
        (tmp / "Dockerfile").write_text(
            "FROM python:latest\n"
            "ENV DB_PASSWORD=supersecretliteral\n"
            "ADD https://example.com/tool.tar.gz /tmp/\n",
            encoding="utf-8",
        )
        (tmp / "deploy.yaml").write_text(
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      containers:\n"
            "        - name: app\n"
            "          securityContext:\n"
            "            privileged: true\n"
            "            runAsUser: 0\n"
            "            capabilities:\n"
            "              add:\n"
            "                - SYS_ADMIN\n",
            encoding="utf-8",
        )
        (tmp / "main.tf").write_text(
            'resource "aws_security_group" "sg" {\n'
            '  ingress {\n'
            '    from_port = 22\n'
            '    to_port = 22\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            '  }\n'
            '}\n'
            'resource "aws_s3_bucket" "b" {\n'
            '  acl = "public-read"\n'
            '  encrypted = false\n'
            '}\n',
            encoding="utf-8",
        )
        out_json = tmp / "iac.json"
        p = _run([sys.executable, str(AUDIT_IAC), "--repo", str(tmp), "--out", str(out_json), "--fail-on", "high"])
        assert p.returncode == 2, f"Expected exit 2, got {p.returncode}: {p.stderr}"
        rules = {f["rule_id"] for f in json.loads(out_json.read_text(encoding="utf-8"))["findings"]}
        expected = {
            "IAC-DOCK-LATEST-001",
            "IAC-DOCK-SECRET-001",
            "IAC-DOCK-ADD-001",
            "IAC-K8S-PRIV-001",
            "IAC-K8S-ROOT-001",
            "IAC-K8S-CAP-001",
            "IAC-K8S-NETPOL-001",
            "IAC-TF-NET-001",
            "IAC-TF-PUB-001",
            "IAC-TF-ENC-001",
        }
        assert rules == expected, f"Expected {sorted(expected)}, got {sorted(rules)}"
        print("PASS: all 10 Dockerfile/K8s/Terraform IaC rules verified")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

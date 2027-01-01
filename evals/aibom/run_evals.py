#!/usr/bin/env python3
"""Eval suite for shared/generate_aibom.py (deterministic CycloneDX 1.7 + zero secret leakage)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GEN_AIBOM = REPO_ROOT / "shared" / "generate_aibom.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-aibom-"))
    try:
        repo = tmp / "repo"
        repo.mkdir()
        (repo / "agent.py").write_text(
            "import openai\n"
            "MODEL = 'gpt-4o'\n"
            "FALLBACK = 'claude-3.5-sonnet'\n",
            encoding="utf-8",
        )
        (repo / "requirements.txt").write_text("anthropic==0.40.0\nlangchain==0.3.0\n", encoding="utf-8")
        secret_val = "sk-SUPER-SECRET-NEVER-LEAK-IN-AIBOM-999"
        (repo / "mcp.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "local-fs": {
                            "command": "npx",
                            "args": ["@modelcontextprotocol/server-filesystem@1.0.0"],
                            "env": {"API_KEY": secret_val},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        out1 = tmp / "aibom1.cdx.json"
        out2 = tmp / "aibom2.cdx.json"
        assert _run([sys.executable, str(GEN_AIBOM), "--repo", str(repo), "--out", str(out1), "--deterministic"]).returncode == 0
        assert _run([sys.executable, str(GEN_AIBOM), "--repo", str(repo), "--out", str(out2), "--deterministic"]).returncode == 0

        raw1 = out1.read_text(encoding="utf-8")
        raw2 = out2.read_text(encoding="utf-8")
        assert raw1 == raw2, "Deterministic AIBOM must be byte-identical"
        assert secret_val not in raw1, "Env secret leaked into AIBOM!"

        bom = json.loads(raw1)
        assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.7"
        assert bom["metadata"]["tools"]["components"][0]["version"] == "2.5.0"
        refs = [c["bom-ref"] for c in bom["components"]]
        assert len(refs) == len(set(refs)) and all(not r.startswith("urn:cdx:") for r in refs)
        names = {c["name"] for c in bom["components"]}
        assert {"gpt-4o", "claude-3.5-sonnet", "openai", "anthropic", "langchain"} <= names, names
        assert len(bom["services"]) == 1 and bom["services"][0]["name"] == "local-fs"
        print("PASS: deterministic CycloneDX 1.7 AIBOM (models, SDKs, MCP services, zero secret leakage)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

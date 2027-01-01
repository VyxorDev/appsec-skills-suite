#!/usr/bin/env python3
"""Eval suite for shared/audit_api_contracts.py (OpenAPI 3.x + GraphQL SDL)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUDIT_API = REPO_ROOT / "shared" / "audit_api_contracts.py"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="appsec-api-"))
    try:
        bad_spec = {
            "openapi": "3.0.3",
            "info": {"title": "demo", "version": "1.0.0"},
            "servers": [{"url": "http://api.example.com"}],
            "paths": {
                "/users": {
                    "post": {
                        "parameters": [
                            {"name": "api_key", "in": "query", "schema": {"type": "string"}}
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"name": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "ok"}},
                    }
                }
            },
        }
        (tmp / "openapi.json").write_text(json.dumps(bad_spec, indent=2), encoding="utf-8")
        (tmp / "schema.graphql").write_text(
            "directive @auth on FIELD_DEFINITION\n"
            "type Query {\n"
            "  users: [User!]\n"
            "}\n"
            "type Mutation {\n"
            "  deleteUser(id: ID!): Boolean\n"
            "}\n",
            encoding="utf-8",
        )
        (tmp / "graphql_server.js").write_text("const cfg = { introspection: true };\n", encoding="utf-8")

        out_json = tmp / "api.json"
        p = _run([sys.executable, str(AUDIT_API), "--repo", str(tmp), "--out", str(out_json), "--fail-on", "high"])
        assert p.returncode == 2, f"Expected exit 2, got {p.returncode}: {p.stderr}"
        rules = {f["rule_id"] for f in json.loads(out_json.read_text(encoding="utf-8"))["findings"]}
        expected = {"API-AUTH-001", "API-TLS-001", "API-MASS-001", "API-LIMIT-001", "API-SENSITIVE-001", "API-GQL-001", "API-GQL-002"}
        assert rules == expected, f"Expected {sorted(expected)}, got {sorted(rules)}"

        # Clean control
        clean_dir = tmp / "clean"
        clean_dir.mkdir()
        clean_spec = {
            "openapi": "3.0.3",
            "info": {"title": "safe", "version": "1.0.0"},
            "servers": [{"url": "https://api.example.com"}],
            "security": [{"bearerAuth": []}],
            "paths": {
                "/items": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {"title": {"type": "string", "maxLength": 100}},
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "ok"}},
                    }
                }
            },
        }
        (clean_dir / "openapi.json").write_text(json.dumps(clean_spec, indent=2), encoding="utf-8")
        c_out = tmp / "clean.json"
        pc = _run([sys.executable, str(AUDIT_API), "--repo", str(clean_dir), "--out", str(c_out), "--fail-on", "low"])
        assert pc.returncode == 0 and json.loads(c_out.read_text(encoding="utf-8"))["finding_count"] == 0
        print("PASS: all 7 OpenAPI/GraphQL contract rules caught and clean spec produced 0 FP")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

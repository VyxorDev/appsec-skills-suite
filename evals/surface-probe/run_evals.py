#!/usr/bin/env python3
"""Automated eval suite for skills/surface-probe."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_DIR = REPO_ROOT / "skills" / "surface-probe"
PROBE = SKILL_DIR / "scripts" / "probe_surface.py"
VALIDATOR = REPO_ROOT / "shared" / "validate_finding.py"
SKILL_VALIDATOR = REPO_ROOT / "shared" / "validate_skill.py"
TMP_DIR = Path(__file__).resolve().parent / ".tmp"


class _WeakHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Powered-By", "Express/4.0")
        self.send_header("Set-Cookie", "sid=abc123; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)


def main() -> int:
    results: list[tuple[str, str]] = []
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    server = HTTPServer(("127.0.0.1", 0), _WeakHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. Non-loopback host refused without --authorized (exit 2)
        ref = _run(
            [
                sys.executable,
                str(PROBE),
                "probe-http",
                "--url",
                "https://example.invalid/api",
                "--out",
                str(TMP_DIR / "blocked.json"),
            ]
        )
        assert ref.returncode == 2, f"Expected exit 2 for unauthorized remote host, got {ref.returncode}: {ref.stderr}"
        assert not (TMP_DIR / "blocked.json").exists()
        results.append(("PASS", "probe-http refused non-loopback host without --authorized (exit 2)"))

        # 2. Loopback passive HTTP posture probe
        probe_out = TMP_DIR / "probe.json"
        http_findings = TMP_DIR / "leads-http.json"
        pr = _run(
            [
                sys.executable,
                str(PROBE),
                "probe-http",
                "--url",
                f"http://127.0.0.1:{port}/health",
                "--timeout",
                "5",
                "--out",
                str(probe_out),
                "--emit-findings",
                str(http_findings),
            ]
        )
        assert pr.returncode == 0, f"probe-http failed: {pr.stdout}{pr.stderr}"
        pdata = json.loads(probe_out.read_text(encoding="utf-8"))
        issue_ids = {i["id"] for i in pdata["issues"]}
        assert "HTTP-HDR-CSP" in issue_ids
        assert "HTTP-COOKIE-FLAGS" in issue_ids
        assert "HTTP-CORS-REFLECT" in issue_ids
        assert "HTTP-BANNER-X_POWERED_BY" in issue_ids
        assert _run([sys.executable, str(VALIDATOR), str(http_findings)]).returncode == 0
        results.append(("PASS", "probe-http flagged weak headers, cookies, reflected CORS, and X-Powered-By"))

        # 3. OpenAPI 3.x static audit
        spec_file = TMP_DIR / "openapi.json"
        spec_file.write_text(
            json.dumps(
                {
                    "openapi": "3.0.3",
                    "info": {"title": "acme-api", "version": "1.0.0"},
                    "servers": [{"url": "http://api.example.invalid"}],
                    "paths": {
                        "/users/{id}": {
                            "delete": {
                                "summary": "Delete user",
                                "parameters": [
                                    {"name": "token", "in": "query", "schema": {"type": "string"}}
                                ],
                                "responses": {"204": {"description": "Deleted"}},
                            }
                        }
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        api_out = TMP_DIR / "api-audit.json"
        api_findings = TMP_DIR / "leads-api.json"
        ap = _run(
            [
                sys.executable,
                str(PROBE),
                "audit-openapi",
                "--spec",
                str(spec_file),
                "--out",
                str(api_out),
                "--emit-findings",
                str(api_findings),
            ]
        )
        assert ap.returncode == 0, f"audit-openapi failed: {ap.stdout}{ap.stderr}"
        adata = json.loads(api_out.read_text(encoding="utf-8"))
        api_ids = {i["id"] for i in adata["issues"]}
        assert "API-NOAUTH-MUTATION" in api_ids
        assert "API-SECRET-QUERY" in api_ids
        assert "API-SRV-HTTP" in api_ids
        assert _run([sys.executable, str(VALIDATOR), str(api_findings)]).returncode == 0
        results.append(("PASS", "audit-openapi flagged unauthenticated DELETE, query token, and cleartext server"))

        # 4. AAIF SKILL.md validation
        sv = _run([sys.executable, str(SKILL_VALIDATOR), str(SKILL_DIR)])
        assert sv.returncode == 0, f"validate_skill failed: {sv.stdout}{sv.stderr}"
        results.append(("PASS", "SKILL.md passed AAIF validation"))

        for status, msg in results:
            print(f"{status}: {msg}")
        print(f"ALL {len(results)} EVAL CHECKS PASSED")
        return 0
    finally:
        server.shutdown()
        server.server_close()
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR)


if __name__ == "__main__":
    raise SystemExit(main())

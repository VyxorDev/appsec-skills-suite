"""MCP drift verification, minimal stdio LSP server, and loopback HTML review viewer."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from ..common import APP_NAME, VERSION, _ensure_shared_on_path, _sha256_file


def _cmd_mcp_drift(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec mcp-drift", description="Check local/repo MCP configs against committed lockfile hashes.")
    parser.add_argument("--repo", default=".", help="Repository directory to scan for MCP configs.")
    parser.add_argument("--lockfile", default="mcp-tools.lock.json", help="Path to committed MCP lockfile.")
    parser.add_argument("--include-home", action="store_true", help="Also inspect ~/.cursor/mcp.json.")
    parser.add_argument("--write-lock", action="store_true", help="Create/update lockfile from discovered MCP configs.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    lock_p = Path(args.lockfile).resolve() if Path(args.lockfile).is_absolute() else (repo / args.lockfile).resolve()
    candidates = [repo / ".mcp.json", repo / "mcp_config.json", repo / ".cursor" / "mcp.json"]
    if args.include_home:
        candidates.append(Path.home() / ".cursor" / "mcp.json")
    cur_hashes = {
        (p.relative_to(repo).as_posix() if p.is_relative_to(repo) else f"home:{p.name}"): _sha256_file(p)
        for p in candidates
        if p.is_file()
    }

    if args.write_lock:
        lock_p.parent.mkdir(parents=True, exist_ok=True)
        lock_p.write_text(json.dumps({"schema_version": "1.0", "configs": cur_hashes}, indent=2) + "\n", encoding="utf-8")
        print(f"MCP_DRIFT_LOCKED: configs={len(cur_hashes)} out={lock_p}")
        return 0

    if not lock_p.is_file():
        print(f"ERROR: lockfile not found: {lock_p}", file=sys.stderr)
        return 1
    expected = json.loads(lock_p.read_text(encoding="utf-8")).get("configs", {})
    drifted = sorted(k for k in set(expected) & set(cur_hashes) if expected[k] != cur_hashes[k])
    added = sorted(set(cur_hashes) - set(expected))
    removed = sorted(set(expected) - set(cur_hashes))
    ok = not (drifted or added or removed)
    rep = {"schema_version": "1.0.0", "ok": ok, "drifted": drifted, "added": added, "removed": removed}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"MCP_DRIFT: status={'PASS' if ok else 'DRIFT'} drifted={len(drifted)} added={len(added)} removed={len(removed)}")
    return 0 if ok else 3


def _cmd_lsp(argv: list[str]) -> int:
    """Minimal zero-dependency stdio JSON-RPC 2.0 LSP server for inline squiggles and code-actions."""
    _ensure_shared_on_path()
    from scan_rules import _load_rule_packs, scan_repo  # noqa: E402

    rules = _load_rule_packs("auto", None)
    sev_map = {"critical": 1, "high": 1, "medium": 2, "low": 3, "info": 3}

    def _send(obj: dict[str, object]) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        sys.stdout.buffer.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        sys.stdout.buffer.flush()

    def _read_msg() -> dict[str, object] | None:
        headers: dict[str, str] = {}
        while True:
            line = sys.stdin.buffer.readline()
            if not line:
                return None
            if line in (b"\r\n", b"\n"):
                break
            if b":" in line:
                k, v = line.decode("ascii", errors="replace").split(":", 1)
                headers[k.strip().lower()] = v.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            return None
        return json.loads(sys.stdin.buffer.read(length).decode("utf-8"))

    def _diagnose(uri: str, text: str | None = None) -> list[dict[str, object]]:
        parsed = urlparse(uri)
        fpath = Path(unquote(parsed.path.lstrip("/") if os.name == "nt" and len(parsed.path) > 2 and parsed.path[2] == ":" else parsed.path))
        diags: list[dict[str, object]] = []
        with tempfile.TemporaryDirectory(prefix="appsec-lsp-") as td:
            tdir = Path(td)
            name = fpath.name or "buffer.py"
            content = text if text is not None else (fpath.read_text(encoding="utf-8", errors="replace") if fpath.is_file() else "")
            (tdir / name).write_text(content, encoding="utf-8")
            cands, _ = scan_repo(tdir, "lsp", [name], rules, set(), include_tests=True)
            for c in cands:
                ln = max(0, int(c["line_start"]) - 1)
                diags.append({
                    "range": {"start": {"line": ln, "character": 0}, "end": {"line": ln, "character": 120}},
                    "severity": sev_map.get(str(c["severity"]).lower(), 2),
                    "code": c["rule_id"],
                    "source": "appsec",
                    "message": f"{c['title']} — {c.get('remediation_hint', '')}",
                })
        return diags

    while True:
        msg = _read_msg()
        if msg is None:
            break
        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if method == "initialize":
            _send({
                "jsonrpc": "2.0", "id": mid,
                "result": {"capabilities": {"textDocumentSync": 1, "codeActionProvider": True}, "serverInfo": {"name": APP_NAME, "version": VERSION}},
            })
        elif method in ("textDocument/didOpen", "textDocument/didSave"):
            td_doc = params.get("textDocument") if isinstance(params.get("textDocument"), dict) else {}
            uri = str(td_doc.get("uri") or "")
            txt = td_doc.get("text") if isinstance(td_doc.get("text"), str) else None
            if uri:
                _send({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": {"uri": uri, "diagnostics": _diagnose(uri, txt)}})
        elif method == "textDocument/codeAction":
            ctx = params.get("context") if isinstance(params.get("context"), dict) else {}
            actions = [
                {"title": f"Suppress {d.get('code')} (add appsec-ignore)", "kind": "quickfix"}
                for d in (ctx.get("diagnostics") or [])
                if isinstance(d, dict) and d.get("code")
            ]
            _send({"jsonrpc": "2.0", "id": mid, "result": actions})
        elif method == "shutdown":
            _send({"jsonrpc": "2.0", "id": mid, "result": None})
        elif method == "exit":
            break
    return 0


def _cmd_serve(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec serve", description="Loopback-only (127.0.0.1) interactive HTML review viewer.")
    parser.add_argument("--local", action="store_true", help="Bind strictly to 127.0.0.1 (enforced always).")
    parser.add_argument("--repo", default=".", help="Repository directory to scan when --report is omitted.")
    parser.add_argument("--report", default="", help="Optional pre-generated HTML or findings JSON report.")
    parser.add_argument("--port", type=int, default=8765, help="Local port (default: 8765).")
    parser.add_argument("--once", action="store_true", help="Build viewer HTML, verify loopback bind, and exit.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from export_sarif import build_html_report, to_schema_findings  # noqa: E402
    from scan_rules import _collect_files, _load_rule_packs, _to_findings, scan_repo  # noqa: E402

    if args.report and Path(args.report).is_file():
        rp = Path(args.report)
        if rp.suffix.lower() == ".html":
            html_bytes = rp.read_bytes()
        else:
            raw = json.loads(rp.read_text(encoding="utf-8"))
            recs = raw.get("findings", raw.get("candidates", raw)) if isinstance(raw, dict) else raw
            html_bytes = build_html_report(to_schema_findings(recs if isinstance(recs, list) else [], rp.stem)).encode("utf-8")
    else:
        repo = Path(args.repo).resolve()
        cands, _ = scan_repo(repo, repo.name, _collect_files(repo, None), _load_rule_packs("auto", None), set())
        html_bytes = build_html_report(_to_findings(cands, repo.name), repo_name=repo.name).encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(html_bytes)

        def log_message(self, format: str, *a: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", args.port), _Handler)
    actual_port = server.server_address[1]
    print(f"SERVE_LOCAL: url=http://127.0.0.1:{actual_port}/ bytes={len(html_bytes)}")
    if args.once:
        server.server_close()
        return 0
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0

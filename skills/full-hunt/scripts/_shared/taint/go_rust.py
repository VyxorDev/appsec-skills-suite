"""Go, Rust, and Java taint extractors plus polyglot cross-file orchestrator."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .js_ts import scan_js_ts_taint
from .models import (
    GO_CALL_SINKS,
    GO_SANITIZER_PATTERNS,
    GO_SINK_RES,
    GO_SOURCE_RE,
    JAVA_CALL_SINKS,
    JAVA_SANITIZER_PATTERNS,
    JAVA_SOURCE_RE,
    RS_CALL_SINKS,
    RS_SANITIZER_PATTERNS,
    RS_SOURCE_RE,
)
from .polyglot_common import _extract_param_names, _scan_scoped_pattern_taint
from .types import EXCLUDED_DIRS, MAX_FILE_BYTES

_GO_FN_DEF_RE = re.compile(r"^func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\(([^)]*)\)", re.MULTILINE)
_GO_ASSIGN_RE = re.compile(r"\b([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)?\s*:?=\s*([^;\n]+(?:\n[ \t]+[^;\n]+)*)")
_RS_ASSIGN_RE = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:\s*[^=]+)?\s*=\s*([^;]+);")
_JAVA_ASSIGN_RE = re.compile(r"\b(?:[A-Za-z0-9_<>\[\]]+\s+)?([A-Za-z_]\w*)\s*=\s*([^;]+);")


def scan_go_taint(files_go: dict[str, str]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    findings: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    go_sink_fns: dict[str, list[tuple[str, int, str, str, str, int, str]]] = {}

    for rel, text in sorted(files_go.items()):
        lines = text.splitlines()
        for m in _GO_FN_DEF_RE.finditer(text):
            fn_name = m.group(1)
            params = _extract_param_names(m.group(2) or "")
            if not fn_name or not params:
                continue
            start_line = text.count("\n", 0, m.start()) + 1
            body = "\n".join(lines[start_line - 1 : min(len(lines), start_line + 35)])
            for rule_id, sev, cwe, s_re, title in GO_SINK_RES:
                for sm in s_re.finditer(body):
                    arg_expr = sm.group(1)
                    for idx, pname in enumerate(params):
                        if re.search(rf"\b{re.escape(pname)}\b", arg_expr):
                            sink_line = start_line + body.count("\n", 0, sm.start())
                            go_sink_fns.setdefault(fn_name, []).append((rel, idx, rule_id, sev, cwe, sink_line, title))

    for rel, text in sorted(files_go.items()):
        for line_idx, line in enumerate(text.splitlines(), start=1):
            if not GO_SOURCE_RE.search(line):
                continue
            for cname in sorted(go_sink_fns.keys()):
                if not re.search(rf"\b{re.escape(cname)}\s*\(", line):
                    continue
                for target_rel, _pidx, rule_id, sev, cwe, sink_line, title in go_sink_fns[cname]:
                    edges.append({"from": rel, "to": target_rel, "symbol": cname, "lang": "go"})
                    findings.append(
                        {
                            "rule_id": rule_id,
                            "severity": sev,
                            "cwe": cwe,
                            "title": f"{title} (cross-file {rel} -> {target_rel}:{cname})",
                            "file": rel,
                            "line": line_idx,
                            "sink_file": target_rel,
                            "sink_line": sink_line,
                            "scope": cname,
                            "source": f"go:{rel}:{line_idx}",
                            "call_chain": [f"{rel}:{line_idx}", f"{target_rel}:{cname}:{sink_line}"],
                            "language": "go",
                        }
                    )

    for rel, text in sorted(files_go.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel, text, "go", GO_SOURCE_RE, GO_SANITIZER_PATTERNS, GO_CALL_SINKS, _GO_ASSIGN_RE, go_rel_guard=True
            )
        )
    return findings, edges


def scan_rust_taint(files_rs: dict[str, str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rel, text in sorted(files_rs.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel, text, "rust", RS_SOURCE_RE, RS_SANITIZER_PATTERNS, RS_CALL_SINKS, _RS_ASSIGN_RE, rs_starts_with_guard=True
            )
        )
    return findings


def scan_java_taint(files_java: dict[str, str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rel, text in sorted(files_java.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel, text, "java", JAVA_SOURCE_RE, JAVA_SANITIZER_PATTERNS, JAVA_CALL_SINKS, _JAVA_ASSIGN_RE
            )
        )
    return findings


def _scan_js_go_cross_file(
    repo: Path,
    *,
    include_tests: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, int]]:
    """Collect and analyze JS/TS, Go, Rust, and Java files in repo."""
    js_exts = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    files_js: dict[str, str] = {}
    files_go: dict[str, str] = {}
    files_rs: dict[str, str] = {}
    files_java: dict[str, str] = {}
    excluded = EXCLUDED_DIRS if include_tests else (EXCLUDED_DIRS | {"tests", "test", "__tests__"})

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in excluded)
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            ext = full.suffix.lower()
            if ext not in js_exts and ext not in {".go", ".rs", ".java"}:
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = full.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            rel = full.relative_to(repo).as_posix()
            if ext == ".go":
                files_go[rel] = text
            elif ext == ".rs":
                files_rs[rel] = text
            elif ext == ".java":
                files_java[rel] = text
            else:
                files_js[rel] = text

    js_findings, js_edges = scan_js_ts_taint(files_js)
    go_findings, go_edges = scan_go_taint(files_go)
    rs_findings = scan_rust_taint(files_rs)
    java_findings = scan_java_taint(files_java)
    return (
        js_findings + go_findings + rs_findings + java_findings,
        (js_edges + go_edges)[:200],
        {
            "js_ts": len(files_js),
            "go": len(files_go),
            "rust": len(files_rs),
            "java": len(files_java),
        },
    )

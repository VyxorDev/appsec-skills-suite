#!/usr/bin/env python3
"""Deterministic Python stdlib AST intra-procedural taint analyzer."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures"}
)

IGNORE_DIRECTIVE_RE = re.compile(
    r"appsec-ignore\s*:\s*([A-Za-z0-9_.,\-\s]+?)(?:\s*--\s*reason\s*:\s*(.*))?$",
    re.IGNORECASE,
)

WEB_REQUEST_ATTRS = frozenset(
    {"args", "form", "json", "data", "values", "headers", "cookies", "GET", "POST"}
)

LLM_CALL_ATTRS = frozenset({"invoke", "run", "generate_content"})

SANITIZER_CALLS = frozenset(
    {"int", "float", "bool", "shlex.quote", "html.escape", "urllib.parse.quote", "quote", "escape"}
)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _parse_inline_ignore(raw_lines: list[str], line_no: int, rule_id: str) -> bool:
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(raw_lines):
            m = IGNORE_DIRECTIVE_RE.search(raw_lines[idx])
            if not m:
                continue
            ids = {tok.strip().upper() for tok in m.group(1).split(",") if tok.strip()}
            if "ALL" in ids or rule_id.upper() in ids:
                return True
    return False


def _is_source_expr(node: ast.AST) -> tuple[bool, str]:
    dotted = _dotted_name(node)
    if dotted in ("sys.argv", "os.environ", "input"):
        return True, dotted
    if dotted.startswith("request.") and dotted.split(".", 1)[1] in WEB_REQUEST_ATTRS:
        return True, dotted
    if dotted.endswith(".output_text"):
        return True, dotted

    # Subscript like sys.argv[1], request.args["x"], .choices[0].message.content, .content[0].text
    if isinstance(node, ast.Subscript):
        ok, label = _is_source_expr(node.value)
        if ok:
            return True, label
    if isinstance(node, ast.Attribute):
        if node.attr in ("content", "text", "output_text"):
            if isinstance(node.value, ast.Attribute) and node.value.attr == "message":
                return True, f"llm.{node.attr}"
            if isinstance(node.value, ast.Subscript) and isinstance(node.value.value, ast.Attribute):
                if node.value.value.attr in ("choices", "content"):
                    return True, f"llm.{node.value.value.attr}.{node.attr}"
        ok, label = _is_source_expr(node.value)
        if ok:
            return True, label

    if isinstance(node, ast.Call):
        fn_name = _dotted_name(node.func)
        if fn_name in ("input", "os.getenv", "os.environ.get"):
            return True, f"{fn_name}()"
        if fn_name.startswith("request.") and fn_name.split(".")[1] in WEB_REQUEST_ATTRS:
            return True, f"{fn_name}()"
        if fn_name.endswith(".get") and (
            fn_name.startswith("request.") or fn_name.startswith("os.environ")
        ):
            return True, f"{fn_name}()"
        if isinstance(node.func, ast.Attribute) and node.func.attr in LLM_CALL_ATTRS:
            base = _dotted_name(node.func.value).lower()
            if any(tok in base for tok in ("llm", "agent", "model", "chain", "client")):
                return True, f"{_dotted_name(node.func)}()"
    return False, ""


def _is_sanitizer_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "name":
        return True
    if isinstance(node, ast.Call):
        fn_name = _dotted_name(node.func)
        if fn_name in SANITIZER_CALLS:
            return True
    return False


def _expr_taint(node: ast.AST | None, env: dict[str, tuple[int, str]]) -> tuple[int, str] | None:
    if node is None:
        return None
    if _is_sanitizer_expr(node):
        return None
    is_src, label = _is_source_expr(node)
    if is_src:
        return (getattr(node, "lineno", 1), label)
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.JoinedStr):
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                hit = _expr_taint(val.value, env)
                if hit is not None:
                    return hit
        return None
    if isinstance(node, ast.BinOp):
        return _expr_taint(node.left, env) or _expr_taint(node.right, env)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "join", "strip", "lstrip", "rstrip", "lower", "upper", "replace"):
            base_hit = _expr_taint(node.func.value, env)
            if base_hit is not None:
                return base_hit
            for a in node.args:
                ah = _expr_taint(a, env)
                if ah is not None:
                    return ah
            for kw in node.keywords:
                kh = _expr_taint(kw.value, env)
                if kh is not None:
                    return kh
            return None
        # Propagate through Path(...) wrapper
        if _dotted_name(node.func) in ("Path", "pathlib.Path", "str"):
            for a in node.args:
                ah = _expr_taint(a, env)
                if ah is not None:
                    return ah
            return None
        return None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            hit = _expr_taint(elt, env)
            if hit is not None:
                return hit
        return None
    if isinstance(node, ast.Dict):
        for v in node.values:
            hit = _expr_taint(v, env)
            if hit is not None:
                return hit
        return None
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        return _expr_taint(node.value, env)
    if isinstance(node, ast.IfExp):
        return _expr_taint(node.body, env) or _expr_taint(node.orelse, env)
    return None


def _has_keyword_true(call: ast.Call, kw_name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _has_safe_yaml_loader(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader":
            name = _dotted_name(kw.value)
            if name.endswith(("SafeLoader", "CSafeLoader")):
                return True
    return False


def _scope_has_path_containment(stmts: list[ast.stmt]) -> bool:
    has_resolve = False
    has_rel = False
    for stmt in stmts:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "resolve":
                    has_resolve = True
                elif node.func.attr == "is_relative_to":
                    has_rel = True
    return has_resolve and has_rel


def _analyze_scope(
    stmts: list[ast.stmt],
    rel_path: str,
    raw_lines: list[str],
    scope_name: str,
) -> tuple[list[dict[str, Any]], int]:
    env: dict[str, tuple[int, str]] = {}
    findings: list[dict[str, Any]] = []
    suppressed = 0
    has_path_guard = _scope_has_path_containment(stmts)

    def _emit(rule_id: str, severity: str, cwe: str, title: str, src_info: tuple[int, str], sink_line: int, sink_name: str, extra: dict[str, Any] | None = None) -> None:
        nonlocal suppressed
        if _parse_inline_ignore(raw_lines, sink_line, rule_id):
            suppressed += 1
            return
        rec: dict[str, Any] = {
            "rule_id": rule_id,
            "severity": severity,
            "cwe": cwe,
            "title": title,
            "file": rel_path,
            "scope": scope_name,
            "source_line": src_info[0],
            "source": src_info[1],
            "sink_line": sink_line,
            "sink": sink_name,
        }
        if extra:
            rec.update(extra)
        findings.append(rec)

    def _check_call(call: ast.Call) -> None:
        fn_name = _dotted_name(call.func)
        sink_line = getattr(call, "lineno", 1)

        # AST-CMD-001: os.system, os.popen, subprocess.*(..., shell=True)
        if fn_name in ("os.system", "os.popen") and call.args:
            taint = _expr_taint(call.args[0], env)
            if taint is not None:
                _emit("AST-CMD-001", "critical", "CWE-78", f"Tainted value reaches {fn_name}()", taint, sink_line, fn_name)
            return
        if fn_name in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"):
            if _has_keyword_true(call, "shell") and call.args:
                taint = _expr_taint(call.args[0], env)
                if taint is not None:
                    _emit("AST-CMD-001", "critical", "CWE-78", f"Tainted value reaches {fn_name}(..., shell=True)", taint, sink_line, fn_name)
            return

        # AST-CODE-001: eval, exec, compile
        if fn_name in ("eval", "exec", "compile") and call.args:
            taint = _expr_taint(call.args[0], env)
            if taint is not None:
                _emit("AST-CODE-001", "critical", "CWE-94", f"Tainted value reaches {fn_name}()", taint, sink_line, fn_name, {"owasp_agentic": "ASI05"})
            return

        # AST-SQLI-001: *.execute(tainted_sql) without parameterized second arg
        if isinstance(call.func, ast.Attribute) and call.func.attr == "execute" and call.args:
            if len(call.args) < 2:
                taint = _expr_taint(call.args[0], env)
                if taint is not None:
                    _emit("AST-SQLI-001", "high", "CWE-89", "Tainted SQL string reaches .execute()", taint, sink_line, fn_name or "execute")
            return

        # AST-DESER-001: pickle.loads, marshal.loads, yaml.load without SafeLoader
        if fn_name in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load") and call.args:
            taint = _expr_taint(call.args[0], env)
            if taint is not None:
                _emit("AST-DESER-001", "critical", "CWE-502", f"Tainted data reaches {fn_name}()", taint, sink_line, fn_name)
            return
        if fn_name == "yaml.load" and call.args and not _has_safe_yaml_loader(call):
            taint = _expr_taint(call.args[0], env)
            if taint is not None:
                _emit("AST-DESER-001", "critical", "CWE-502", "Tainted data reaches yaml.load() without SafeLoader", taint, sink_line, fn_name)
            return

        # AST-SSRF-001: urllib.request.urlopen, requests.*, httpx.*
        if fn_name in ("urllib.request.urlopen", "requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post"):
            url_node = call.args[1] if fn_name == "requests.request" and len(call.args) >= 2 else (call.args[0] if call.args else None)
            taint = _expr_taint(url_node, env)
            if taint is not None:
                _emit("AST-SSRF-001", "high", "CWE-918", f"Tainted URL reaches {fn_name}()", taint, sink_line, fn_name)
            return

        # AST-PATH-001: open(tainted) or Path(tainted).read_text/write_text without resolve+is_relative_to
        if fn_name == "open" and call.args and not has_path_guard:
            taint = _expr_taint(call.args[0], env)
            if taint is not None:
                _emit("AST-PATH-001", "high", "CWE-22", "Tainted path reaches open() without containment check", taint, sink_line, fn_name)
            return
        if isinstance(call.func, ast.Attribute) and call.func.attr in ("read_text", "write_text", "read_bytes", "write_bytes") and not has_path_guard:
            taint = _expr_taint(call.func.value, env)
            if taint is not None:
                _emit("AST-PATH-001", "high", "CWE-22", f"Tainted path reaches .{call.func.attr}() without containment check", taint, sink_line, call.func.attr)

    def _visit_stmt(stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.Assign):
            taint = _expr_taint(stmt.value, env)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    if taint is not None:
                        env[tgt.id] = taint
                    else:
                        env.pop(tgt.id, None)
            for node in ast.walk(stmt.value):
                if isinstance(node, ast.Call):
                    _check_call(node)
            return
        if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            taint = _expr_taint(stmt.value, env)
            if isinstance(stmt.target, ast.Name):
                if taint is not None:
                    env[stmt.target.id] = taint
                else:
                    env.pop(stmt.target.id, None)
            for node in ast.walk(stmt.value):
                if isinstance(node, ast.Call):
                    _check_call(node)
            return
        if isinstance(stmt, ast.AugAssign):
            rhs_taint = _expr_taint(stmt.value, env)
            if isinstance(stmt.target, ast.Name) and rhs_taint is not None:
                env[stmt.target.id] = env.get(stmt.target.id) or rhs_taint
            for node in ast.walk(stmt.value):
                if isinstance(node, ast.Call):
                    _check_call(node)
            return
        # Generic statement walk for calls and nested control-flow bodies
        for field_name in ("value", "test", "iter"):
            sub = getattr(stmt, field_name, None)
            if isinstance(sub, ast.AST):
                for node in ast.walk(sub):
                    if isinstance(node, ast.Call):
                        _check_call(node)
        if isinstance(stmt, ast.With) or isinstance(stmt, ast.AsyncWith):
            for item in stmt.items:
                for node in ast.walk(item.context_expr):
                    if isinstance(node, ast.Call):
                        _check_call(node)
        for body_attr in ("body", "orelse", "handlers", "finalbody"):
            children = getattr(stmt, body_attr, None)
            if isinstance(children, list):
                for child in children:
                    if isinstance(child, ast.ExceptHandler):
                        for hstmt in child.body:
                            _visit_stmt(hstmt)
                    elif isinstance(child, ast.stmt):
                        _visit_stmt(child)

    for s in stmts:
        _visit_stmt(s)
    return findings, suppressed


def scan_python_file(path: Path, rel_path: str) -> tuple[list[dict[str, Any]], int, bool]:
    """Return (findings, suppressed_count, had_syntax_error)."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    raw_lines = raw_text.splitlines()
    try:
        tree = ast.parse(raw_text, filename=rel_path)
    except SyntaxError:
        return [], 0, True

    findings: list[dict[str, Any]] = []
    suppressed = 0
    f_mod, s_mod = _analyze_scope(tree.body, rel_path, raw_lines, "<module>")
    findings.extend(f_mod)
    suppressed += s_mod

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            f_fn, s_fn = _analyze_scope(node.body, rel_path, raw_lines, node.name)
            findings.extend(f_fn)
            suppressed += s_fn
    return findings, suppressed, False


def scan_repo_taint(repo: Path, include_tests: bool = False) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    files_scanned = 0
    syntax_errors = 0
    suppressed_total = 0

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            rel = full.relative_to(repo).as_posix()
            if not include_tests and rel.lower().startswith("evals/fixtures/"):
                continue
            files_scanned += 1
            f_list, supp, syn_err = scan_python_file(full, rel)
            if syn_err:
                syntax_errors += 1
            suppressed_total += supp
            findings.extend(f_list)

    findings.sort(key=lambda f: (f["file"], f["sink_line"], f["rule_id"]))
    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "files_scanned": files_scanned,
        "syntax_errors_skipped": syntax_errors,
        "suppressed_count": suppressed_total,
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Deterministic Python AST intra-procedural taint scanner.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", help="Optional output JSON report path.")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/fixtures/ and test dirs.")
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds this severity (default: none).",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    report = scan_repo_taint(repo, include_tests=bool(args.include_tests))
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"AST_TAINT: files={report['files_scanned']} findings={report['finding_count']} "
        f"syntax_errors={report['syntax_errors_skipped']} suppressed={report['suppressed_count']}"
    )
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

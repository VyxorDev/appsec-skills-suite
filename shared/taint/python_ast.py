"""Python AST import collection, inter-procedural driver, and GraphQL/gRPC entrypoints."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .engine import _analyze_scope, _resolve_callee_key
from .go_rust import _scan_js_go_cross_file
from .types import (
    DEFAULT_MAX_DEPTH,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_FUNCTIONS,
    MAX_ITERATIONS,
    SCHEMA_VERSION,
    FnInfo,
    FnSummary,
    TaintState,
    _collect_py_files,
    _dedupe_findings,
    _dotted_name,
    _module_name_from_rel,
    _parse_inline_ignore,
)


def _collect_imports(tree: ast.Module, module_name: str) -> dict[str, str]:
    imports: dict[str, str] = {}
    pkg = module_name.rsplit(".", 1)[0] if "." in module_name else ""
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                imports[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level > 0:
                pkg_parts = pkg.split(".") if pkg else []
                up = node.level - 1
                base_parts = pkg_parts[: len(pkg_parts) - up] if (up <= len(pkg_parts) and up) else (list(pkg_parts) if up <= len(pkg_parts) else [])
                if base:
                    base_parts.append(base)
                base = ".".join(p for p in base_parts if p)
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                imports[local] = f"{base}.{alias.name}" if base else alias.name
    return imports


def scan_python_file(path: Path, rel_path: str) -> tuple[list[dict[str, Any]], int, bool]:
    """Intra-procedural single-file scan (backward-compatible helper)."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    raw_lines = raw_text.splitlines()
    try:
        tree = ast.parse(raw_text, filename=rel_path)
    except SyntaxError:
        return [], 0, True

    imports = _collect_imports(tree, _module_name_from_rel(rel_path))
    findings: list[dict[str, Any]] = []
    suppressed = 0
    f_mod, s_mod = _analyze_scope(tree.body, rel_path, raw_lines, "<module>", imports)
    findings.extend(f_mod)
    suppressed += s_mod

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            f_fn, s_fn = _analyze_scope(node.body, rel_path, raw_lines, node.name, imports)
            findings.extend(f_fn)
            suppressed += s_fn
    return findings, suppressed, False


def scan_repo_taint(
    repo: Path,
    include_tests: bool = False,
    *,
    mode: str = "inter",
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> dict[str, Any]:
    """Run repo-wide taint analysis (Python inter/intra + JS/TS, Go, Rust, Java)."""
    max_depth = max(1, min(12, int(max_depth)))
    py_files = _collect_py_files(repo, include_tests=include_tests)
    truncated = len(py_files) > MAX_FILES
    if truncated:
        py_files = py_files[:MAX_FILES]

    if mode == "intra":
        findings: list[dict[str, Any]] = []
        syntax_errors = 0
        suppressed_total = 0
        for full, rel in py_files:
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            fl, sp, se = scan_python_file(full, rel)
            findings.extend(fl)
            suppressed_total += sp
            if se:
                syntax_errors += 1
        findings = _dedupe_findings(findings)
        return {
            "schema_version": SCHEMA_VERSION,
            "mode": "intra",
            "repo": repo.name,
            "files_scanned": len(py_files),
            "functions_indexed": 0,
            "max_depth": max_depth,
            "iterations_used": 1,
            "truncated_by_cap": truncated,
            "syntax_errors_skipped": syntax_errors,
            "suppressed_count": suppressed_total,
            "finding_count": len(findings),
            "findings": findings,
        }

    parsed_modules: list[tuple[str, str, ast.Module, list[str], dict[str, str]]] = []
    fn_by_key: dict[str, FnInfo] = {}
    fn_by_mod_name: dict[tuple[str, str], str] = {}
    fn_by_simple_name: dict[str, list[str]] = {}
    syntax_errors = 0

    for full, rel in py_files:
        try:
            if full.stat().st_size > MAX_FILE_BYTES:
                continue
            raw_bytes = full.read_bytes()
            if b"\x00" in raw_bytes[:4096]:
                continue
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            tree = ast.parse(raw_text, filename=rel)
        except (OSError, SyntaxError):
            syntax_errors += 1
            continue
        mod_name = _module_name_from_rel(rel)
        raw_lines = raw_text.splitlines()
        imports = _collect_imports(tree, mod_name)
        parsed_modules.append((rel, mod_name, tree, raw_lines, imports))

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if len(fn_by_key) >= MAX_FUNCTIONS:
                    truncated = True
                    break
                pnames = [a.arg for a in node.args.args]
                key = f"{rel}:{node.name}"
                info = FnInfo(
                    key=key, rel_path=rel, module_name=mod_name, name=node.name,
                    node=node, raw_lines=raw_lines, param_names=pnames, imports=imports,
                )
                fn_by_key[key] = info
                fn_by_mod_name[(mod_name, node.name)] = key
                fn_by_simple_name.setdefault(node.name, []).append(key)

    summaries: dict[str, FnSummary] = {k: FnSummary() for k in fn_by_key}
    iterations_used = 0
    for _it in range(MAX_ITERATIONS):
        iterations_used += 1
        changed = False
        for key in sorted(fn_by_key.keys()):
            info = fn_by_key[key]
            init_env: dict[str, TaintState] = {
                pname: TaintState(info.node.lineno, f"param:{pname}", frozenset(), (key,), param_idx=idx)
                for idx, pname in enumerate(info.param_names)
            }
            new_sum = FnSummary()

            def _resolve(call: ast.Call, _info: FnInfo = info) -> str | None:
                return _resolve_callee_key(call, _info.rel_path, _info.imports, fn_by_key, fn_by_mod_name, fn_by_simple_name)

            _analyze_scope(
                info.node.body, info.rel_path, info.raw_lines, info.name, info.imports,
                init_env=init_env, summaries=summaries, resolve_callee=_resolve,
                max_depth=max_depth, summary_out=new_sum,
            )
            old = summaries[key]
            if (
                old.returns_source != new_sum.returns_source
                or old.returns_from_params != new_sum.returns_from_params
                or old.param_sinks != new_sum.param_sinks
            ):
                summaries[key] = new_sum
                changed = True
        if not changed:
            break

    findings = []
    suppressed_total = 0
    for rel, _mod_name, tree, raw_lines, imports in parsed_modules:
        def _resolve_mod(call: ast.Call, _rel: str = rel, _imp: dict[str, str] = imports) -> str | None:
            return _resolve_callee_key(call, _rel, _imp, fn_by_key, fn_by_mod_name, fn_by_simple_name)

        fm, sm = _analyze_scope(
            tree.body, rel, raw_lines, "<module>", imports,
            summaries=summaries, resolve_callee=_resolve_mod, max_depth=max_depth,
        )
        findings.extend(fm)
        suppressed_total += sm

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_init_env: dict[str, TaintState] = {}
                arg_names = [a.arg for a in node.args.args]
                is_gql_resolver = (
                    (node.name.startswith("resolve_") and "info" in arg_names[:3])
                    or any(
                        any(tok in _dotted_name(dec.func if isinstance(dec, ast.Call) else dec).lower() for tok in ("strawberry.field", "strawberry.mutation", "query.field", "mutation.field", "gql"))
                        for dec in node.decorator_list
                    )
                )
                is_grpc_handler = (
                    len(arg_names) >= 3
                    and arg_names[0] == "self"
                    and any(tok in arg_names[1].lower() for tok in ("request", "req"))
                    and any(tok in arg_names[2].lower() for tok in ("context", "ctx"))
                )
                if is_gql_resolver:
                    for a in node.args.args:
                        if a.arg not in ("self", "cls", "info", "context", "ctx", "root", "parent"):
                            fn_init_env[a.arg] = TaintState(node.lineno, f"graphql:{node.name}({a.arg})", frozenset(), (f"{rel}:{node.name}",))
                    fn_src = ast.unparse(node) if hasattr(ast, "unparse") else ""
                    dec_names = " ".join(_dotted_name(d.func if isinstance(d, ast.Call) else d).lower() for d in node.decorator_list)
                    has_auth = bool(
                        re.search(r"\b(?:user|auth|permission|role|is_authenticated|require_auth|login_required|token)\b", fn_src, re.IGNORECASE)
                        or re.search(r"(?:auth|login|permission|role)", dec_names)
                    )
                    if not has_auth and not _parse_inline_ignore(raw_lines, node.lineno, "GQL-AUTH-001"):
                        findings.append(
                            {
                                "rule_id": "GQL-AUTH-001",
                                "severity": "medium",
                                "cwe": "CWE-862",
                                "title": f"GraphQL resolver '{node.name}' lacks explicit authorization check",
                                "file": rel,
                                "scope": node.name,
                                "source_line": node.lineno,
                                "source": f"graphql:{node.name}",
                                "sink_line": node.lineno,
                                "sink": node.name,
                                "interprocedural": False,
                                "call_chain": [f"{rel}:{node.name}"],
                            }
                        )
                elif is_grpc_handler:
                    fn_init_env[arg_names[1]] = TaintState(node.lineno, f"grpc:{node.name}({arg_names[1]})", frozenset(), (f"{rel}:{node.name}",))

                ff, sf = _analyze_scope(
                    node.body, rel, raw_lines, node.name, imports,
                    init_env=fn_init_env or None,
                    summaries=summaries, resolve_callee=_resolve_mod, max_depth=max_depth,
                )
                findings.extend(ff)
                suppressed_total += sf

    findings = _dedupe_findings(findings)
    cross_lang_findings, cross_lang_edges, cross_lang_files = _scan_js_go_cross_file(repo, include_tests=include_tests)
    findings = _dedupe_findings(findings + cross_lang_findings)
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "inter",
        "repo": repo.name,
        "files_scanned": (
            len(parsed_modules)
            + cross_lang_files["js_ts"]
            + cross_lang_files["go"]
            + cross_lang_files["rust"]
            + cross_lang_files["java"]
        ),
        "functions_indexed": len(fn_by_key),
        "max_depth": max_depth,
        "iterations_used": iterations_used,
        "truncated_by_cap": truncated,
        "syntax_errors_skipped": syntax_errors,
        "suppressed_count": suppressed_total,
        "language_coverage": {
            "python": len(parsed_modules),
            "js_ts": cross_lang_files["js_ts"],
            "go": cross_lang_files["go"],
            "rust": cross_lang_files["rust"],
            "java": cross_lang_files["java"],
        },
        "call_graph_edges": cross_lang_edges,
        "finding_count": len(findings),
        "findings": findings,
    }

"""Core inter-procedural Python dataflow graph and taint propagation engine."""

from __future__ import annotations

import ast
from typing import Any

from .guards import (
    _body_always_exits,
    _extract_isinstance_guard_var,
    _extract_path_guard_var,
    _has_keyword_true,
    _has_safe_yaml_loader,
    _is_source_expr,
    _resolve_callee_key,
    _resolve_sanitizer_tags,
)
from .types import (
    DEFAULT_MAX_DEPTH,
    MAX_EDGES_PER_FN,
    FnSummary,
    ParamSink,
    TaintState,
    _dotted_name,
    _escalate_severity,
    _line_classification,
    _parse_inline_ignore,
)


def _combine_taints(items: list[TaintState]) -> TaintState | None:
    if not items:
        return None
    common_san = set(items[0].sanitized_for)
    for t in items[1:]:
        common_san &= set(t.sanitized_for)
    best = items[0]
    for t in items[1:]:
        if len(t.sanitized_for) < len(best.sanitized_for):
            best = t
    return TaintState(
        best.source_line,
        best.source_label,
        frozenset(common_san),
        best.call_chain,
        best.param_idx,
    )


def _expr_taint(
    node: ast.AST | None,
    env: dict[str, TaintState],
    imports: dict[str, str],
    guarded_path_vars: set[str],
    resolve_callee: Any = None,
    summaries: dict[str, FnSummary] | None = None,
    caller_label: str = "",
) -> TaintState | None:
    if node is None:
        return None

    if isinstance(node, ast.Attribute) and node.attr == "name":
        base_t = _expr_taint(node.value, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
        return base_t.with_sanitizer(frozenset({"path"})) if base_t is not None else None

    is_src, label = _is_source_expr(node)
    if is_src:
        chain = (caller_label,) if caller_label else ()
        return TaintState(getattr(node, "lineno", 1), label, frozenset(), chain)

    if isinstance(node, ast.Name):
        st = env.get(node.id)
        if st is not None and node.id in guarded_path_vars:
            return st.with_sanitizer(frozenset({"path"}))
        return st

    if isinstance(node, ast.JoinedStr):
        hits = [
            _expr_taint(v.value, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
            for v in node.values
            if isinstance(v, ast.FormattedValue)
        ]
        return _combine_taints([h for h in hits if h is not None])

    if isinstance(node, ast.BinOp):
        left_t = _expr_taint(node.left, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
        right_t = _expr_taint(node.right, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
        return _combine_taints([h for h in (left_t, right_t) if h is not None])

    if isinstance(node, ast.Call):
        san_tags = _resolve_sanitizer_tags(node, imports)
        if san_tags is not None:
            if "all" in san_tags:
                return None
            inner_hits = [
                _expr_taint(a, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
                for a in node.args
            ]
            combined = _combine_taints([h for h in inner_hits if h is not None])
            return combined.with_sanitizer(san_tags) if combined is not None else None

        if isinstance(node.func, ast.Attribute) and node.func.attr in (
            "format", "join", "strip", "lstrip", "rstrip", "lower", "upper", "replace", "resolve", "expanduser",
        ):
            hits: list[TaintState] = []
            bt = _expr_taint(node.func.value, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
            if bt is not None:
                hits.append(bt)
            for a in node.args:
                ah = _expr_taint(a, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
                if ah is not None:
                    hits.append(ah)
            for kw in node.keywords:
                kh = _expr_taint(kw.value, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
                if kh is not None:
                    hits.append(kh)
            return _combine_taints(hits)

        if _dotted_name(node.func) in ("Path", "pathlib.Path", "str", "bytes"):
            hits = [
                _expr_taint(a, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
                for a in node.args
            ]
            return _combine_taints([h for h in hits if h is not None])

        if resolve_callee is not None and summaries is not None:
            ckey = resolve_callee(node)
            if ckey and ckey in summaries:
                summ = summaries[ckey]
                hits = []
                if summ.returns_source is not None:
                    rs = summ.returns_source
                    hits.append(rs.with_chain(caller_label) if caller_label else rs)
                for pidx, p_san in summ.returns_from_params.items():
                    if pidx < len(node.args):
                        at = _expr_taint(node.args[pidx], env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
                        if at is not None:
                            merged = at.with_sanitizer(p_san)
                            if "all" not in merged.sanitized_for:
                                hits.append(merged.with_chain(ckey))
                return _combine_taints(hits)
        return None

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        hits = [_expr_taint(e, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label) for e in node.elts]
        return _combine_taints([h for h in hits if h is not None])

    if isinstance(node, ast.Dict):
        hits = [_expr_taint(v, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label) for v in node.values]
        return _combine_taints([h for h in hits if h is not None])

    if isinstance(node, (ast.Attribute, ast.Subscript)):
        return _expr_taint(node.value, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)

    if isinstance(node, ast.IfExp):
        bt = _expr_taint(node.body, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
        ot = _expr_taint(node.orelse, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
        return _combine_taints([h for h in (bt, ot) if h is not None])

    return None


def _analyze_scope(
    stmts: list[ast.stmt],
    rel_path: str,
    raw_lines: list[str],
    scope_name: str,
    imports: dict[str, str],
    *,
    init_env: dict[str, TaintState] | None = None,
    summaries: dict[str, FnSummary] | None = None,
    resolve_callee: Any = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
    summary_out: FnSummary | None = None,
) -> tuple[list[dict[str, Any]], int]:
    env: dict[str, TaintState] = dict(init_env or {})
    guarded_path_vars: set[str] = set()
    path_aliases: dict[str, str] = {}
    findings: list[dict[str, Any]] = []
    suppressed = 0
    caller_label = f"{rel_path}:{scope_name}"

    def _eval(expr: ast.AST | None) -> TaintState | None:
        return _expr_taint(expr, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)

    def _mark_path_guarded(var_name: str, target_set: set[str]) -> None:
        target_set.add(var_name)
        origin = path_aliases.get(var_name)
        if origin:
            target_set.add(origin)
        for k, v in path_aliases.items():
            if v == var_name:
                target_set.add(k)

    def _emit_or_summarize(
        rule_id: str,
        severity: str,
        cwe: str,
        sink_tag: str,
        title: str,
        src_state: TaintState,
        sink_line: int,
        sink_name: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        nonlocal suppressed
        if not src_state.is_tainted_for(sink_tag):
            return
        if src_state.param_idx is not None and summary_out is not None:
            ps = ParamSink(
                param_idx=src_state.param_idx,
                rule_id=rule_id,
                severity=severity,
                cwe=cwe,
                sink_tag=sink_tag,
                title=title,
                sink_file=rel_path,
                sink_scope=scope_name,
                sink_line=sink_line,
                sink_name=sink_name,
                sanitized_for=src_state.sanitized_for,
                call_chain=src_state.call_chain or (caller_label,),
                owasp_agentic=(extra or {}).get("owasp_agentic", ""),
            )
            if ps not in summary_out.param_sinks and len(summary_out.param_sinks) < MAX_EDGES_PER_FN:
                summary_out.param_sinks.append(ps)
            return
        if src_state.param_idx is not None:
            return
        if _parse_inline_ignore(raw_lines, sink_line, rule_id):
            suppressed += 1
            return
        chain = list(src_state.call_chain)
        if caller_label not in chain:
            chain.insert(0, caller_label)
        if len(chain) > max_depth + 1:
            return
        rec: dict[str, Any] = {
            "rule_id": rule_id,
            "severity": _escalate_severity(severity, src_state.classification),
            "cwe": cwe,
            "title": title,
            "file": rel_path,
            "scope": scope_name,
            "source_line": src_state.source_line,
            "source": src_state.source_label,
            "sink_line": sink_line,
            "sink": sink_name,
            "interprocedural": len(chain) > 1,
            "call_chain": chain,
        }
        if src_state.classification:
            rec["data_classification"] = src_state.classification
        if extra:
            rec.update(extra)
        findings.append(rec)

    def _check_call(call: ast.Call) -> None:
        fn_name = _dotted_name(call.func)
        sink_line = getattr(call, "lineno", 1)

        if fn_name in ("os.system", "os.popen") and call.args:
            taint = _eval(call.args[0])
            if taint is not None:
                _emit_or_summarize("AST-CMD-001", "critical", "CWE-78", "cmd", f"Tainted value reaches {fn_name}()", taint, sink_line, fn_name)
            return
        if fn_name in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"):
            if _has_keyword_true(call, "shell") and call.args:
                taint = _eval(call.args[0])
                if taint is not None:
                    _emit_or_summarize("AST-CMD-001", "critical", "CWE-78", "cmd", f"Tainted value reaches {fn_name}(..., shell=True)", taint, sink_line, fn_name)
            return
        if fn_name in ("eval", "exec", "compile") and call.args:
            taint = _eval(call.args[0])
            if taint is not None:
                _emit_or_summarize("AST-CODE-001", "critical", "CWE-94", "code", f"Tainted value reaches {fn_name}()", taint, sink_line, fn_name, {"owasp_agentic": "ASI05"})
            return
        if isinstance(call.func, ast.Attribute) and call.func.attr == "execute" and call.args:
            q_taint = _eval(call.args[0])
            if q_taint is not None:
                _emit_or_summarize("AST-SQLI-001", "high", "CWE-89", "sql", "Tainted SQL string reaches .execute()", q_taint, sink_line, fn_name or "execute")
            return
        if fn_name in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load") and call.args:
            taint = _eval(call.args[0])
            if taint is not None:
                _emit_or_summarize("AST-DESER-001", "critical", "CWE-502", "deser", f"Tainted data reaches {fn_name}()", taint, sink_line, fn_name)
            return
        if fn_name == "yaml.load" and call.args and not _has_safe_yaml_loader(call):
            taint = _eval(call.args[0])
            if taint is not None:
                _emit_or_summarize("AST-DESER-001", "critical", "CWE-502", "deser", "Tainted data reaches yaml.load() without SafeLoader", taint, sink_line, fn_name)
            return
        if fn_name in ("urllib.request.urlopen", "requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post"):
            url_node = call.args[1] if fn_name == "requests.request" and len(call.args) >= 2 else (call.args[0] if call.args else None)
            taint = _eval(url_node)
            if taint is not None:
                _emit_or_summarize("AST-SSRF-001", "high", "CWE-918", "ssrf", f"Tainted URL reaches {fn_name}()", taint, sink_line, fn_name)
            return
        if fn_name in ("print", "logging.info", "logging.warning", "logging.error", "logger.info", "logger.debug", "logger.error") and call.args:
            for a in call.args:
                at = _eval(a)
                if at is not None and at.classification in ("pii", "secret"):
                    _emit_or_summarize("AST-CLASS-LEAK-001", "high", "CWE-532", "log", f"@{at.classification}-tagged data reaches {fn_name}()", at, sink_line, fn_name)
                    break
            return
        if fn_name == "open" and call.args:
            taint = _eval(call.args[0])
            if taint is not None:
                _emit_or_summarize("AST-PATH-001", "high", "CWE-22", "path", "Tainted path reaches open() without containment check", taint, sink_line, fn_name)
            return
        if isinstance(call.func, ast.Attribute) and call.func.attr in ("read_text", "write_text", "read_bytes", "write_bytes"):
            taint = _eval(call.func.value)
            if taint is not None:
                _emit_or_summarize("AST-PATH-001", "high", "CWE-22", "path", f"Tainted path reaches .{call.func.attr}() without containment check", taint, sink_line, call.func.attr)
            return

        if resolve_callee is not None and summaries is not None:
            ckey = resolve_callee(call)
            if ckey and ckey in summaries:
                for ps in summaries[ckey].param_sinks:
                    if ps.param_idx < len(call.args):
                        arg_taint = _eval(call.args[ps.param_idx])
                        if arg_taint is None:
                            continue
                        merged = arg_taint.with_sanitizer(ps.sanitized_for)
                        if not merged.is_tainted_for(ps.sink_tag):
                            continue
                        if merged.param_idx is not None and summary_out is not None:
                            new_chain = (caller_label,) + ps.call_chain
                            if len(new_chain) <= max_depth + 1:
                                new_ps = ParamSink(
                                    param_idx=merged.param_idx, rule_id=ps.rule_id, severity=ps.severity,
                                    cwe=ps.cwe, sink_tag=ps.sink_tag, title=ps.title, sink_file=ps.sink_file,
                                    sink_scope=ps.sink_scope, sink_line=ps.sink_line, sink_name=ps.sink_name,
                                    sanitized_for=merged.sanitized_for, call_chain=new_chain, owasp_agentic=ps.owasp_agentic,
                                )
                                if new_ps not in summary_out.param_sinks and len(summary_out.param_sinks) < MAX_EDGES_PER_FN:
                                    summary_out.param_sinks.append(new_ps)
                        elif merged.param_idx is None:
                            full_chain = list(merged.call_chain)
                            if caller_label not in full_chain:
                                full_chain.append(caller_label)
                            for hop in ps.call_chain:
                                if hop not in full_chain:
                                    full_chain.append(hop)
                            if len(full_chain) > max_depth + 1:
                                continue
                            if _parse_inline_ignore(raw_lines, sink_line, ps.rule_id):
                                suppressed += 1
                                continue
                            rec: dict[str, Any] = {
                                "rule_id": ps.rule_id, "severity": ps.severity, "cwe": ps.cwe,
                                "title": f"{ps.title} (via {len(full_chain) - 1}-hop call)",
                                "file": ps.sink_file, "scope": ps.sink_scope,
                                "source_line": merged.source_line, "source": merged.source_label,
                                "sink_line": ps.sink_line, "sink": ps.sink_name,
                                "interprocedural": len(full_chain) > 1, "call_chain": full_chain,
                            }
                            if ps.owasp_agentic:
                                rec["owasp_agentic"] = ps.owasp_agentic
                            findings.append(rec)

    def _visit_stmt(stmt: ast.stmt) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                rt = _eval(stmt.value)
                for node in ast.walk(stmt.value):
                    if isinstance(node, ast.Call):
                        _check_call(node)
                if summary_out is not None and rt is not None:
                    if rt.param_idx is not None:
                        existing = summary_out.returns_from_params.get(rt.param_idx)
                        summary_out.returns_from_params[rt.param_idx] = rt.sanitized_for if existing is None else (existing & rt.sanitized_for)
                    elif summary_out.returns_source is None:
                        summary_out.returns_source = rt
            return
        if isinstance(stmt, ast.Assign):
            taint = _eval(stmt.value)
            cls_tag = _line_classification(raw_lines, getattr(stmt, "lineno", 1))
            if cls_tag:
                taint = (
                    TaintState(getattr(stmt, "lineno", 1), f"classified:{cls_tag}", frozenset(), (caller_label,), classification=cls_tag)
                    if taint is None
                    else TaintState(taint.source_line, taint.source_label, taint.sanitized_for, taint.call_chain, taint.param_idx, classification=cls_tag)
                )
            alias_src: str | None = None
            if isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "resolve":
                if isinstance(stmt.value.func.value, ast.Name):
                    alias_src = stmt.value.func.value.id
            elif isinstance(stmt.value, ast.Name):
                alias_src = stmt.value.id
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    if taint is not None:
                        env[tgt.id] = taint
                    else:
                        env.pop(tgt.id, None)
                    guarded_path_vars.discard(tgt.id)
                    if alias_src:
                        path_aliases[tgt.id] = alias_src
                    else:
                        path_aliases.pop(tgt.id, None)
            for node in ast.walk(stmt.value):
                if isinstance(node, ast.Call):
                    _check_call(node)
            return
        if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            taint = _eval(stmt.value)
            if isinstance(stmt.target, ast.Name):
                if taint is not None:
                    env[stmt.target.id] = taint
                else:
                    env.pop(stmt.target.id, None)
                guarded_path_vars.discard(stmt.target.id)
            for node in ast.walk(stmt.value):
                if isinstance(node, ast.Call):
                    _check_call(node)
            return
        if isinstance(stmt, ast.AugAssign):
            rhs_taint = _eval(stmt.value)
            if isinstance(stmt.target, ast.Name) and rhs_taint is not None:
                prev = env.get(stmt.target.id)
                env[stmt.target.id] = _combine_taints([x for x in (prev, rhs_taint) if x is not None]) or rhs_taint
            for node in ast.walk(stmt.value):
                if isinstance(node, ast.Call):
                    _check_call(node)
            return
        if isinstance(stmt, ast.If):
            for node in ast.walk(stmt.test):
                if isinstance(node, ast.Call):
                    _check_call(node)
            g_var, g_neg = _extract_path_guard_var(stmt.test)
            i_var, i_neg = _extract_isinstance_guard_var(stmt.test)
            saved_guards = set(guarded_path_vars)
            saved_env = dict(env)
            if g_var is not None and not g_neg:
                _mark_path_guarded(g_var, guarded_path_vars)
            if i_var is not None and not i_neg:
                env.pop(i_var, None)
            for child in stmt.body:
                _visit_stmt(child)
            body_exits = _body_always_exits(stmt.body)
            guarded_path_vars.clear()
            guarded_path_vars.update(saved_guards)
            env.clear()
            env.update(saved_env)
            if g_var is not None and g_neg and body_exits:
                _mark_path_guarded(g_var, guarded_path_vars)
            if i_var is not None and i_neg and body_exits:
                env.pop(i_var, None)
            for child in stmt.orelse:
                _visit_stmt(child)
            return

        for field_name in ("value", "test", "iter"):
            sub = getattr(stmt, field_name, None)
            if isinstance(sub, ast.AST):
                for node in ast.walk(sub):
                    if isinstance(node, ast.Call):
                        _check_call(node)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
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

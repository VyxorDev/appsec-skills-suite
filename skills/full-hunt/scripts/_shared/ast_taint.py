#!/usr/bin/env python3
"""Deterministic Python stdlib AST inter-procedural taint analyzer (v2)."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "2.0.0"
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 2_000
MAX_FUNCTIONS = 10_000
MAX_ITERATIONS = 5
DEFAULT_MAX_DEPTH = 6
MAX_EDGES_PER_FN = 64

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "_shared"}
)

IGNORE_DIRECTIVE_RE = re.compile(
    r"appsec-ignore\s*:\s*([A-Za-z0-9_.,\-\s]+?)(?:\s*--\s*reason\s*:\s*(.*))?$",
    re.IGNORECASE,
)

WEB_REQUEST_ATTRS = frozenset(
    {"args", "form", "json", "data", "values", "headers", "cookies", "GET", "POST"}
)

LLM_CALL_ATTRS = frozenset({"invoke", "run", "generate_content"})

# Sink-specific sanitizer mapping (empty set is never stored; "all" neutralizes every sink).
SANITIZER_TAGS: dict[str, frozenset[str]] = {
    "int": frozenset({"all"}),
    "float": frozenset({"all"}),
    "bool": frozenset({"all"}),
    "shlex.quote": frozenset({"cmd"}),
    "pipes.quote": frozenset({"cmd"}),
    "html.escape": frozenset({"html"}),
    "markupsafe.escape": frozenset({"html"}),
    "bleach.clean": frozenset({"html"}),
    "urllib.parse.quote": frozenset({"url_component"}),
    "urllib.parse.quote_plus": frozenset({"url_component"}),
    "re.escape": frozenset({"regex"}),
    "os.path.basename": frozenset({"path"}),
}


@dataclass(frozen=True)
class TaintState:
    source_line: int
    source_label: str
    sanitized_for: frozenset[str] = field(default_factory=frozenset)
    call_chain: tuple[str, ...] = field(default_factory=tuple)
    param_idx: int | None = None
    classification: str = ""  # "", "pii", or "secret"

    def is_tainted_for(self, sink_tag: str) -> bool:
        if "all" in self.sanitized_for:
            return False
        if sink_tag in self.sanitized_for:
            return False
        return True

    def with_sanitizer(self, tags: frozenset[str]) -> "TaintState":
        return TaintState(
            self.source_line,
            self.source_label,
            self.sanitized_for | tags,
            self.call_chain,
            self.param_idx,
            self.classification,
        )

    def with_chain(self, caller: str) -> "TaintState":
        if caller in self.call_chain:
            return self
        return TaintState(
            self.source_line,
            self.source_label,
            self.sanitized_for,
            self.call_chain + (caller,),
            self.param_idx,
            self.classification,
        )


@dataclass(frozen=True)
class ParamSink:
    param_idx: int
    rule_id: str
    severity: str
    cwe: str
    sink_tag: str
    title: str
    sink_file: str
    sink_scope: str
    sink_line: int
    sink_name: str
    sanitized_for: frozenset[str] = field(default_factory=frozenset)
    call_chain: tuple[str, ...] = field(default_factory=tuple)
    owasp_agentic: str = ""


@dataclass
class FnSummary:
    returns_source: TaintState | None = None
    returns_from_params: dict[int, frozenset[str]] = field(default_factory=dict)
    param_sinks: list[ParamSink] = field(default_factory=list)


@dataclass
class FnInfo:
    key: str  # "<rel_path>:<name>"
    rel_path: str
    module_name: str
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    raw_lines: list[str]
    param_names: list[str]
    imports: dict[str, str]  # local alias -> dotted module/symbol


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


_CLASSIFICATION_RE = re.compile(r"@(pii|secret)\b", re.IGNORECASE)


def _line_classification(raw_lines: list[str], line_no: int) -> str:
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(raw_lines):
            m = _CLASSIFICATION_RE.search(raw_lines[idx])
            if m:
                return m.group(1).lower()
    return ""


def _escalate_severity(severity: str, cls_tag: str) -> str:
    if not cls_tag:
        return severity
    order = ["info", "low", "medium", "high", "critical"]
    if severity not in order:
        return severity
    idx = min(len(order) - 1, order.index(severity) + 1)
    return order[idx]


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


def _module_name_from_rel(rel_posix: str) -> str:
    p = rel_posix
    if p.endswith(".py"):
        p = p[:-3]
    if p.endswith("/__init__"):
        p = p[: -len("/__init__")]
    return p.replace("/", ".").strip(".")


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
                if up <= len(pkg_parts):
                    base_parts = pkg_parts[: len(pkg_parts) - up] if up else list(pkg_parts)
                else:
                    base_parts = []
                if base:
                    base_parts.append(base)
                base = ".".join(p for p in base_parts if p)
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                imports[local] = f"{base}.{alias.name}" if base else alias.name
    return imports


def _is_source_expr(node: ast.AST) -> tuple[bool, str]:
    dotted = _dotted_name(node)
    if dotted in ("sys.argv", "os.environ", "input"):
        return True, dotted
    if dotted.startswith(("request.", "req.", "flask.request.")):
        attr = dotted.rsplit(".", 1)[-1]
        if attr in WEB_REQUEST_ATTRS:
            return True, dotted
    if dotted.endswith(".output_text"):
        return True, dotted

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
        if fn_name in ("input", "os.getenv", "os.environ.get", "click.prompt", "prompt"):
            return True, f"{fn_name}()"
        if fn_name.endswith(".parse_args"):
            return True, f"{fn_name}()"
        if fn_name.startswith(("request.", "req.", "flask.request.")) and fn_name.rsplit(".", 1)[-1] in WEB_REQUEST_ATTRS:
            return True, f"{fn_name}()"
        if fn_name.endswith(".get") and (
            fn_name.startswith(("request.", "req.", "flask.request.", "os.environ"))
        ):
            return True, f"{fn_name}()"
        if isinstance(node.func, ast.Attribute) and node.func.attr in LLM_CALL_ATTRS:
            base = _dotted_name(node.func.value).lower()
            if any(tok in base for tok in ("llm", "agent", "model", "chain", "client")):
                return True, f"{_dotted_name(node.func)}()"
    return False, ""


def _resolve_sanitizer_tags(call: ast.Call, imports: dict[str, str]) -> frozenset[str] | None:
    fn_name = _dotted_name(call.func)
    if fn_name in SANITIZER_TAGS:
        return SANITIZER_TAGS[fn_name]
    # Resolve imported aliases (e.g. from shlex import quote -> quote())
    if fn_name in imports and imports[fn_name] in SANITIZER_TAGS:
        return SANITIZER_TAGS[imports[fn_name]]
    parts = fn_name.split(".", 1)
    if len(parts) == 2 and parts[0] in imports:
        resolved = f"{imports[parts[0]]}.{parts[1]}"
        if resolved in SANITIZER_TAGS:
            return SANITIZER_TAGS[resolved]
    return None


def _combine_taints(items: list[TaintState]) -> TaintState | None:
    if not items:
        return None
    # Conservative intersection of sanitizer tags across tainted inputs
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


def _extract_path_guard_var(test: ast.expr, negated: bool = False) -> tuple[str | None, bool]:
    """Extract variable name if test checks var.resolve().is_relative_to(...) or os.path.commonpath(...)."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _extract_path_guard_var(test.operand, negated=not negated)
    if isinstance(test, ast.Call):
        if isinstance(test.func, ast.Attribute) and test.func.attr == "is_relative_to":
            base = test.func.value
            if isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute) and base.func.attr == "resolve":
                base = base.func.value
            if isinstance(base, ast.Name):
                return base.id, negated
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        left = test.left
        if isinstance(left, ast.Call) and _dotted_name(left.func) in ("os.path.commonpath", "commonpath"):
            if left.args and isinstance(left.args[0], (ast.List, ast.Tuple)) and len(left.args[0].elts) >= 2:
                for elt in left.args[0].elts:
                    if isinstance(elt, ast.Name):
                        is_neq = isinstance(test.ops[0], ast.NotEq)
                        if isinstance(test.ops[0], (ast.Eq, ast.NotEq)):
                            return elt.id, (negated ^ is_neq)
    return None, False


def _extract_isinstance_guard_var(test: ast.expr, negated: bool = False) -> tuple[str | None, bool]:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _extract_isinstance_guard_var(test.operand, negated=not negated)
    if isinstance(test, ast.Call) and _dotted_name(test.func) == "isinstance" and len(test.args) == 2:
        if isinstance(test.args[0], ast.Name):
            type_arg = test.args[1]
            safe_types = {"int", "float", "bool"}
            names: list[str] = []
            if isinstance(type_arg, ast.Name):
                names.append(type_arg.id)
            elif isinstance(type_arg, ast.Tuple):
                names.extend(e.id for e in type_arg.elts if isinstance(e, ast.Name))
            if names and all(n in safe_types for n in names):
                return test.args[0].id, negated
    return None, False


def _body_always_exits(stmts: list[ast.stmt]) -> bool:
    return any(isinstance(s, (ast.Raise, ast.Return, ast.Continue, ast.Break)) for s in stmts)


def _resolve_callee_key(
    call: ast.Call,
    cur_rel: str,
    cur_imports: dict[str, str],
    fn_by_key: dict[str, FnInfo],
    fn_by_mod_name: dict[tuple[str, str], str],
    fn_by_simple_name: dict[str, list[str]],
) -> str | None:
    fn_name = _dotted_name(call.func)
    if not fn_name:
        return None
    # 1. Same-file function
    local_key = f"{cur_rel}:{fn_name}"
    if local_key in fn_by_key:
        return local_key
    # 2. Direct import: from helpers import run_cmd [as rc]
    if fn_name in cur_imports:
        dotted = cur_imports[fn_name]
        if "." in dotted:
            mod, sym = dotted.rsplit(".", 1)
            if (mod, sym) in fn_by_mod_name:
                return fn_by_mod_name[(mod, sym)]
    # 3. Module-qualified import: import helpers [as h]; h.run_cmd(...)
    if "." in fn_name:
        head, tail = fn_name.split(".", 1)
        if head in cur_imports:
            dotted = f"{cur_imports[head]}.{tail}"
            if "." in dotted:
                mod, sym = dotted.rsplit(".", 1)
                if (mod, sym) in fn_by_mod_name:
                    return fn_by_mod_name[(mod, sym)]
    # 4. Unambiguous match only if simple name exists in same directory/package?
    # Avoid blind cross-repo name collisions; require import or same-file!
    return None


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

    # Path(x).name neutralizes path traversal
    if isinstance(node, ast.Attribute) and node.attr == "name":
        base_t = _expr_taint(node.value, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
        if base_t is not None:
            return base_t.with_sanitizer(frozenset({"path"}))
        return None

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
        # Explicit sink-specific sanitizer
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

        # Safe string/path wrappers that preserve taint
        if isinstance(node.func, ast.Attribute) and node.func.attr in (
            "format",
            "join",
            "strip",
            "lstrip",
            "rstrip",
            "lower",
            "upper",
            "replace",
            "resolve",
            "expanduser",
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

        # Inter-procedural summary propagation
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
                                merged = merged.with_chain(ckey)
                                hits.append(merged)
                return _combine_taints(hits)
        return None

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        hits = [
            _expr_taint(e, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
            for e in node.elts
        ]
        return _combine_taints([h for h in hits if h is not None])

    if isinstance(node, ast.Dict):
        hits = [
            _expr_taint(v, env, imports, guarded_path_vars, resolve_callee, summaries, caller_label)
            for v in node.values
        ]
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
    path_aliases: dict[str, str] = {}  # derived var -> source var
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
        final_sev = _escalate_severity(severity, src_state.classification)
        rec: dict[str, Any] = {
            "rule_id": rule_id,
            "severity": final_sev,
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

        # AST-CMD-001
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

        # AST-CODE-001
        if fn_name in ("eval", "exec", "compile") and call.args:
            taint = _eval(call.args[0])
            if taint is not None:
                _emit_or_summarize("AST-CODE-001", "critical", "CWE-94", "code", f"Tainted value reaches {fn_name}()", taint, sink_line, fn_name, {"owasp_agentic": "ASI05"})
            return

        # AST-SQLI-001: ALWAYS check SQL query string (args[0]) even if params tuple/kwarg is supplied!
        if isinstance(call.func, ast.Attribute) and call.func.attr == "execute" and call.args:
            q_taint = _eval(call.args[0])
            if q_taint is not None:
                _emit_or_summarize("AST-SQLI-001", "high", "CWE-89", "sql", "Tainted SQL string reaches .execute()", q_taint, sink_line, fn_name or "execute")
            return

        # AST-DESER-001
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

        # AST-SSRF-001
        if fn_name in ("urllib.request.urlopen", "requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post"):
            url_node = call.args[1] if fn_name == "requests.request" and len(call.args) >= 2 else (call.args[0] if call.args else None)
            taint = _eval(url_node)
            if taint is not None:
                _emit_or_summarize("AST-SSRF-001", "high", "CWE-918", "ssrf", f"Tainted URL reaches {fn_name}()", taint, sink_line, fn_name)
            return

        # AST-CLASS-LEAK-001: @pii / @secret tagged variable leaves boundary via log/print/http
        if fn_name in ("print", "logging.info", "logging.warning", "logging.error", "logger.info", "logger.debug", "logger.error") and call.args:
            for a in call.args:
                at = _eval(a)
                if at is not None and at.classification in ("pii", "secret"):
                    _emit_or_summarize("AST-CLASS-LEAK-001", "high", "CWE-532", "log", f"@{at.classification}-tagged data reaches {fn_name}()", at, sink_line, fn_name)
                    break
            return

        # AST-PATH-001 (variable-bound confinement only!)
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

        # Inter-procedural callee sink propagation
        if resolve_callee is not None and summaries is not None:
            ckey = resolve_callee(call)
            if ckey and ckey in summaries:
                summ = summaries[ckey]
                for ps in summ.param_sinks:
                    if ps.param_idx < len(call.args):
                        arg_taint = _eval(call.args[ps.param_idx])
                        if arg_taint is None:
                            continue
                        merged = arg_taint.with_sanitizer(ps.sanitized_for)
                        if not merged.is_tainted_for(ps.sink_tag):
                            continue
                        # Build chain: caller -> inner callee chain
                        if merged.param_idx is not None and summary_out is not None:
                            new_chain = (caller_label,) + ps.call_chain
                            if len(new_chain) <= max_depth + 1:
                                new_ps = ParamSink(
                                    param_idx=merged.param_idx,
                                    rule_id=ps.rule_id,
                                    severity=ps.severity,
                                    cwe=ps.cwe,
                                    sink_tag=ps.sink_tag,
                                    title=ps.title,
                                    sink_file=ps.sink_file,
                                    sink_scope=ps.sink_scope,
                                    sink_line=ps.sink_line,
                                    sink_name=ps.sink_name,
                                    sanitized_for=merged.sanitized_for,
                                    call_chain=new_chain,
                                    owasp_agentic=ps.owasp_agentic,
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
                                "rule_id": ps.rule_id,
                                "severity": ps.severity,
                                "cwe": ps.cwe,
                                "title": f"{ps.title} (via {len(full_chain) - 1}-hop call)",
                                "file": ps.sink_file,
                                "scope": ps.sink_scope,
                                "source_line": merged.source_line,
                                "source": merged.source_label,
                                "sink_line": ps.sink_line,
                                "sink": ps.sink_name,
                                "interprocedural": len(full_chain) > 1,
                                "call_chain": full_chain,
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
                        if existing is None:
                            summary_out.returns_from_params[rt.param_idx] = rt.sanitized_for
                        else:
                            summary_out.returns_from_params[rt.param_idx] = existing & rt.sanitized_for
                    elif summary_out.returns_source is None:
                        summary_out.returns_source = rt
            return
        if isinstance(stmt, ast.Assign):
            taint = _eval(stmt.value)
            cls_tag = _line_classification(raw_lines, getattr(stmt, "lineno", 1))
            if cls_tag:
                if taint is None:
                    taint = TaintState(getattr(stmt, "lineno", 1), f"classified:{cls_tag}", frozenset(), (caller_label,), classification=cls_tag)
                else:
                    taint = TaintState(taint.source_line, taint.source_label, taint.sanitized_for, taint.call_chain, taint.param_idx, classification=cls_tag)
            # Track simple p2 = p1.resolve() alias for variable-bound confinement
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
                # Positive branch: guarded only inside body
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
                # Early-return negative guard: safe for remainder of scope!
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


def _collect_py_files(repo: Path, include_tests: bool) -> list[tuple[Path, str]]:
    items: list[tuple[Path, str]] = []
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
            items.append((full, rel))
    return items


def _dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    best: dict[tuple[str, int, str, str], dict[str, Any]] = {}
    for f in findings:
        key = (str(f["file"]), int(f["sink_line"]), str(f["rule_id"]), str(f.get("source", "")))
        prev = best.get(key)
        if prev is None or len(f.get("call_chain", [])) < len(prev.get("call_chain", [])):
            best[key] = f
    out = list(best.values())
    out.sort(key=lambda f: (f["file"], f["sink_line"], f["rule_id"]))
    return out


def scan_repo_taint(
    repo: Path,
    include_tests: bool = False,
    *,
    mode: str = "inter",
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> dict[str, Any]:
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

    # Pass 1: parse & index symbols/imports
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
                info = FnInfo(key=key, rel_path=rel, module_name=mod_name, name=node.name, node=node, raw_lines=raw_lines, param_names=pnames, imports=imports)
                fn_by_key[key] = info
                fn_by_mod_name[(mod_name, node.name)] = key
                fn_by_simple_name.setdefault(node.name, []).append(key)

    # Pass 2: bounded fixed-point summary inference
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
                info.node.body,
                info.rel_path,
                info.raw_lines,
                info.name,
                info.imports,
                init_env=init_env,
                summaries=summaries,
                resolve_callee=_resolve,
                max_depth=max_depth,
                summary_out=new_sum,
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

    # Pass 3: emit findings across modules & all functions (including nested/class methods)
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
                # Treat GraphQL resolver & gRPC servicer params as tainted sources when entering the handler
                fn_init_env: dict[str, TaintState] = {}
                is_gql_resolver = node.name.startswith("resolve_") or any(
                    any(tok in _dotted_name(dec.func if isinstance(dec, ast.Call) else dec).lower() for tok in ("strawberry.field", "strawberry.mutation", "query.field", "mutation.field", "gql"))
                    for dec in node.decorator_list
                )
                arg_names = [a.arg for a in node.args.args]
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
                    # Check missing auth guard inside GraphQL resolver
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


def _strip_c_comments(text: str, rel: str) -> str:
    script_dir = Path(__file__).resolve().parent
    if str(script_dir) not in sys.path:
        sys.path.insert(0, str(script_dir))
    try:
        from comment_stripper import strip_comments_preserve_lines  # noqa: E402

        return strip_comments_preserve_lines(text, rel)
    except ImportError:
        return text


def _find_matching_brace(text: str, open_idx: int) -> int:
    """Return index of matching '}' for '{' at open_idx, ignoring quoted strings."""
    depth = 0
    in_str: str | None = None
    escaped = False
    n = len(text)
    i = open_idx
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_str is not None:
            if ch == "\\" and in_str != "`":
                escaped = True
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_balanced_call_args(text: str, open_paren_idx: int) -> tuple[str, int]:
    """Return (args_inside_parens, close_paren_idx) handling multiline nested calls and strings."""
    depth = 0
    in_str: str | None = None
    escaped = False
    n = len(text)
    i = open_paren_idx
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_str is not None:
            if ch == "\\" and in_str != "`":
                escaped = True
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i], i
        i += 1
    return text[open_paren_idx + 1 :], n - 1


def _split_top_level_args(args_str: str) -> list[str]:
    """Split comma-separated call arguments at paren/bracket depth 0."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_str: str | None = None
    escaped = False
    for ch in args_str:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_str is not None:
            buf.append(ch)
            if ch == "\\" and in_str != "`":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _mask_span_preserve_newlines(chars: list[str], start: int, end: int) -> None:
    for i in range(start, end):
        if chars[i] != "\n":
            chars[i] = " "


_JS_FN_HEADER_RE = re.compile(
    r"""(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*([A-Za-z_$][\w$]*)?\s*\([^)]*\)\s*\{"""
    r"""|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{"""
    r"""|(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{"""
)
_GO_FN_HEADER_RE = re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)?\s*\([^)]*\)(?:\s*(?:\([^)]*\)|[^{;\n]+))?\s*\{")
_RS_FN_HEADER_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\([^)]*\)(?:\s*->\s*[^{;]+)?\s*\{")
_JAVA_FN_HEADER_RE = re.compile(
    r"\b(?:public|private|protected)\s+(?:static\s+|final\s+|synchronized\s+)*[A-Za-z0-9_<>,\[\]\s]+\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:throws\s+[^{]+)?\{"
)


def _extract_scoped_bodies(text: str, lang: str) -> list[tuple[str, int, str]]:
    """Extract (scope_name, start_offset, body_text) with nested function bodies masked out so taint never leaks."""
    if lang == "js_ts":
        hdr_re = _JS_FN_HEADER_RE
    elif lang == "go":
        hdr_re = _GO_FN_HEADER_RE
    elif lang == "rust":
        hdr_re = _RS_FN_HEADER_RE
    elif lang == "java":
        hdr_re = _JAVA_FN_HEADER_RE
    else:
        return [("<module>", 0, text)]

    spans: list[tuple[str, int, int]] = []
    for m in hdr_re.finditer(text):
        open_brace = m.end() - 1
        close_brace = _find_matching_brace(text, open_brace)
        if close_brace <= open_brace:
            continue
        name = ""
        for grp in m.groups():
            if grp:
                name = grp
                break
        if not name:
            name = "<anonymous>"
        spans.append((name, open_brace + 1, close_brace))

    # Build scopes with nested child function spans masked out
    scopes: list[tuple[str, int, str]] = []
    for i, (name, s_start, s_end) in enumerate(spans):
        chars = list(text[s_start:s_end])
        for j, (_, c_start, c_end) in enumerate(spans):
            if i != j and c_start >= s_start and c_end <= s_end:
                _mask_span_preserve_newlines(chars, c_start - s_start, c_end - s_start)
        scopes.append((name, s_start, "".join(chars)))

    # Module-level scope with all function bodies masked out
    mod_chars = list(text)
    for _, s_start, s_end in spans:
        _mask_span_preserve_newlines(mod_chars, s_start, s_end)
    mod_text = "".join(mod_chars)
    if mod_text.strip():
        scopes.append(("<module>", 0, mod_text))
    return scopes


_JS_FN_DEF_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)"
    r"|(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"
)
_JS_IMPORT_SYM_RE = re.compile(
    r"""import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["']"""
    r"""|(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*["']([^"']+)["']\s*\)"""
)
_JS_SOURCE_RE = re.compile(r"\b(?:req\.(?:query|body|params|headers|cookies|vhost|url|originalUrl)|request\.(?:json|text)|process\.env)\b")
_JS_SANITIZER_PATTERNS: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = (
    (re.compile(r"\bDOMPurify\.sanitize\s*\("), frozenset({"html"})),
    (re.compile(r"\bencodeURI(?:Component)?\s*\("), frozenset({"url", "html"})),
    (re.compile(r"\bpath\.basename\s*\("), frozenset({"path"})),
)
# (rule_id, severity, cwe, sink_tag, call_open_re, arg_index, title)
_JS_CALL_SINKS: tuple[tuple[str, str, str, str, re.Pattern[str], int, str], ...] = (
    ("TAINT-JS-CMD-001", "high", "CWE-78", "cmd", re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s*\("), 0, "Command injection via tainted argument"),
    ("TAINT-JS-EVAL-001", "high", "CWE-94", "code", re.compile(r"\b(?:eval|Function)\s*\("), 0, "Code execution via tainted input"),
    ("TAINT-JS-SQL-001", "high", "CWE-89", "sql", re.compile(r"\.query\s*\("), 0, "Potential SQL injection via tainted query"),
    ("TAINT-JS-REDIR-001", "medium", "CWE-601", "url", re.compile(r"\bres\.redirect\s*\("), -1, "Open redirect via tainted res.redirect destination"),
    ("TAINT-JS-PATH-001", "high", "CWE-22", "path", re.compile(r"\b(?:fs\.readFile(?:Sync)?|res\.sendFile)\s*\("), 0, "Path traversal via tainted file path"),
)
_JS_INNERHTML_RE = re.compile(r"\binnerHTML\s*=\s*([^;\n]+)")

_JS_SINK_RES: tuple[tuple[str, str, str, re.Pattern[str], str], ...] = (
    ("TAINT-JS-CMD-001", "high", "CWE-78", re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*([^,\n)]+)"), "Command injection via tainted argument"),
    ("TAINT-JS-EVAL-001", "high", "CWE-94", re.compile(r"\b(?:eval|Function)\s*\(\s*([^,\n)]+)"), "Code execution via tainted input"),
    ("TAINT-JS-SQL-001", "high", "CWE-89", re.compile(r"\.query\s*\(\s*([^,\n)]+)"), "Potential SQL injection via tainted query"),
    ("TAINT-JS-XSS-001", "medium", "CWE-79", re.compile(r"\binnerHTML\s*=\s*([^;\n]+)"), "Potential DOM XSS via tainted innerHTML"),
    ("TAINT-JS-REDIR-001", "medium", "CWE-601", re.compile(r"\bres\.redirect\s*\(\s*([^,\n)]+)"), "Open redirect via tainted res.redirect destination"),
    ("TAINT-JS-PATH-001", "high", "CWE-22", re.compile(r"\b(?:fs\.readFile(?:Sync)?|res\.sendFile)\s*\(\s*([^,\n)]+)"), "Path traversal via tainted file path"),
)

_GO_FN_DEF_RE = re.compile(r"^func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\(([^)]*)\)", re.MULTILINE)
_GO_SOURCE_RE = re.compile(r"\b(?:r\.URL\.Query\(\)|r\.FormValue\(|r\.Header\.Get\(|r\.PathValue\(|chi\.URLParam\(|r\.URL\.Path\b|os\.Args|os\.Getenv\(|req\.Get[A-Z]\w*\()")
_GO_SANITIZER_PATTERNS: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = (
    (re.compile(r"\bfilepath\.(?:Clean|Base)\s*\("), frozenset({"path"})),
    (re.compile(r"\bfilepath\.Rel\s*\("), frozenset({"path"})),
)
_GO_CALL_SINKS: tuple[tuple[str, str, str, str, re.Pattern[str], int, str], ...] = (
    ("TAINT-GO-CMD-001", "high", "CWE-78", "cmd", re.compile(r"\bexec\.Command(?:Context)?\s*\("), -1, "Command injection via tainted exec.Command"),
    ("TAINT-GO-SQL-001", "high", "CWE-89", "sql", re.compile(r"\.(?:Query|Exec)(?:Context)?\s*\("), 0, "Potential SQL injection via tainted query"),
    ("TAINT-GO-REDIR-001", "medium", "CWE-601", "url", re.compile(r"\bhttp\.Redirect\s*\("), 2, "Open redirect via tainted http.Redirect URL"),
    ("TAINT-GO-PATH-001", "high", "CWE-22", "path", re.compile(r"\bos\.Open(?:File)?\s*\("), 0, "Path traversal via tainted os.Open path"),
)
_GO_SINK_RES: tuple[tuple[str, str, str, re.Pattern[str], str], ...] = (
    ("TAINT-GO-CMD-001", "high", "CWE-78", re.compile(r"\bexec\.Command(?:Context)?\s*\(\s*([^)\n]+)"), "Command injection via tainted exec.Command"),
    ("TAINT-GO-SQL-001", "high", "CWE-89", re.compile(r"\.(?:Query|Exec)(?:Context)?\s*\(\s*([^)\n]+)"), "Potential SQL injection via tainted query"),
    ("TAINT-GO-REDIR-001", "medium", "CWE-601", re.compile(r"\bhttp\.Redirect\s*\([^,\n]+,[^,\n]+,\s*([^,\n)]+)"), "Open redirect via tainted http.Redirect URL"),
    ("TAINT-GO-PATH-001", "high", "CWE-22", re.compile(r"\bos\.Open(?:File)?\s*\(\s*([^,\n)]+)"), "Path traversal via tainted os.Open path"),
)
_CALL_ARG_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(([^)\n]*)\)")

_RS_SOURCE_RE = re.compile(
    r"\b(?:std::env::args|env::args|std::env::var|env::var|axum::extract::(?:Query|Path|Form|Json)|actix_web::web::(?:Query|Path|Form|Json)|web::(?:Query|Path|Form|Json)|\.match_info\(\))"
)
_RS_SANITIZER_PATTERNS: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = (
    (re.compile(r"\.canonicalize\s*\("), frozenset({"path"})),
    (re.compile(r"\.file_name\s*\("), frozenset({"path"})),
)
_RS_CALL_SINKS: tuple[tuple[str, str, str, str, re.Pattern[str], int, str], ...] = (
    ("TAINT-RS-CMD-001", "high", "CWE-78", "cmd", re.compile(r"\b(?:std::process::)?Command::new\s*\("), 0, "Command injection via tainted Command::new"),
    ("TAINT-RS-PATH-001", "high", "CWE-22", "path", re.compile(r"\b(?:std::)?fs::(?:File::open|read_to_string|read)\s*\("), 0, "Path traversal via tainted filesystem path"),
    ("TAINT-RS-SQL-001", "high", "CWE-89", "sql", re.compile(r"\bsqlx::query\s*\("), 0, "Potential SQL injection via tainted sqlx query"),
)

_JAVA_SOURCE_RE = re.compile(
    r"\b(?:request|req|httpReq)\.(?:getParameter|getHeader|getQueryString|getParameterValues|getRequestURI)\s*\("
    r"|@(?:RequestParam|PathVariable|RequestHeader)\b"
)
_JAVA_SANITIZER_PATTERNS: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = (
    (re.compile(r"\bFilenameUtils\.getName\s*\("), frozenset({"path"})),
    (re.compile(r"\bURLEncoder\.encode\s*\("), frozenset({"url", "html"})),
    (re.compile(r"\bStringEscapeUtils\.escapeHtml4\s*\("), frozenset({"html"})),
)
_JAVA_CALL_SINKS: tuple[tuple[str, str, str, str, re.Pattern[str], int, str], ...] = (
    ("TAINT-JAVA-CMD-001", "critical", "CWE-78", "cmd", re.compile(r"\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|\bRuntime\.exec\s*\(|\bnew\s+ProcessBuilder\s*\("), -1, "Command injection via tainted Runtime.exec/ProcessBuilder"),
    ("TAINT-JAVA-SQL-001", "high", "CWE-89", "sql", re.compile(r"\.(?:executeQuery|executeUpdate|execute)\s*\("), 0, "Potential SQL injection via tainted JDBC query"),
    ("TAINT-JAVA-PATH-001", "high", "CWE-22", "path", re.compile(r"\b(?:new\s+File|Paths\.get|Files\.readAllBytes|Files\.readString)\s*\("), -1, "Path traversal via tainted Java file path"),
    ("TAINT-JAVA-REDIR-001", "medium", "CWE-601", "url", re.compile(r"\.sendRedirect\s*\("), 0, "Open redirect via tainted sendRedirect URL"),
)


def _inline_sanitized_tags(expr: str, patterns: tuple[tuple[re.Pattern[str], frozenset[str]], ...]) -> frozenset[str]:
    tags: set[str] = set()
    for pat, stags in patterns:
        if pat.search(expr):
            tags.update(stags)
    return frozenset(tags)


def _select_sink_arg(args_str: str, arg_index: int) -> str:
    parts = _split_top_level_args(args_str)
    if not parts:
        return args_str
    if arg_index == -1:
        # res.redirect(code, url) -> pick last arg if multiple; exec.Command -> join all
        return parts[-1] if len(parts) >= 2 else parts[0]
    if 0 <= arg_index < len(parts):
        return parts[arg_index]
    return args_str


def _expr_has_unsanitized_taint(
    expr: str,
    sink_tag: str,
    source_re: re.Pattern[str],
    san_patterns: tuple[tuple[re.Pattern[str], frozenset[str]], ...],
    tainted_vars: dict[str, tuple[int, frozenset[str]]],
    call_line: int,
) -> int | None:
    """Return source line if expr flows tainted data unsanitized for sink_tag, else None."""
    inline_san = _inline_sanitized_tags(expr, san_patterns)
    if sink_tag in inline_san or "all" in inline_san:
        return None
    if source_re.search(expr):
        return call_line
    for vname, (vline, vsan) in tainted_vars.items():
        if sink_tag in vsan or "all" in vsan:
            continue
        if re.search(rf"\b{re.escape(vname)}\b", expr):
            return vline
    return None


def _scan_scoped_pattern_taint(
    rel: str,
    raw_text: str,
    lang: str,
    source_re: re.Pattern[str],
    san_patterns: tuple[tuple[re.Pattern[str], frozenset[str]], ...],
    call_sinks: tuple[tuple[str, str, str, str, re.Pattern[str], int, str], ...],
    assign_re: re.Pattern[str],
    *,
    extra_innerhtml: bool = False,
    go_rel_guard: bool = False,
    rs_starts_with_guard: bool = False,
) -> list[dict[str, Any]]:
    """Function-scoped, sanitizer-aware, multiline taint scanner for JS/TS, Go, Rust, and Java."""
    stripped_text = _strip_c_comments(raw_text, rel)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    for scope_name, scope_offset, body in _extract_scoped_bodies(stripped_text, lang):
        # Fresh per-function taint table so siblings never leak!
        tainted_vars: dict[str, tuple[int, frozenset[str]]] = {}
        rel_guarded_vars: set[str] = set()

        # Pre-check Java annotations on method header for Spring controllers
        if lang == "java" and scope_name != "<module>":
            line_start = stripped_text.count("\n", 0, scope_offset) + 1
            header_slice = stripped_text[max(0, scope_offset - 220) : scope_offset]
            for pm in re.finditer(r"@(?:RequestParam|PathVariable|RequestHeader)(?:\([^)]*\))?\s+[A-Za-z0-9_<>,\[\]]+\s+([A-Za-z_]\w*)", header_slice):
                tainted_vars[pm.group(1)] = (line_start, frozenset())

        # Walk assignments in textual order (supports multiline right-hand sides ending at ; or \n)
        for am in assign_re.finditer(body):
            vname = am.group(1)
            rhs = am.group(2)
            abs_pos = scope_offset + am.start()
            assign_line = stripped_text.count("\n", 0, abs_pos) + 1
            san_tags = _inline_sanitized_tags(rhs, san_patterns)
            if source_re.search(rhs):
                tainted_vars[vname] = (assign_line, san_tags)
                continue
            # Propagation from an already-tainted variable in this same function
            propagated: tuple[int, frozenset[str]] | None = None
            for prev_name, (prev_line, prev_san) in tainted_vars.items():
                if prev_name != vname and re.search(rf"\b{re.escape(prev_name)}\b", rhs):
                    propagated = (prev_line, prev_san | san_tags)
                    break
            if propagated is not None:
                tainted_vars[vname] = propagated
            elif vname in tainted_vars and san_tags:
                old_line, old_san = tainted_vars[vname]
                tainted_vars[vname] = (old_line, old_san | san_tags)

        # Go guard: filepath.Rel(base, p) in this scope marks referenced vars path-safe
        if go_rel_guard:
            for gm in re.finditer(r"\bfilepath\.Rel\s*\(", body):
                gargs, _ = _extract_balanced_call_args(body, gm.end() - 1)
                for vname in list(tainted_vars.keys()):
                    if re.search(rf"\b{re.escape(vname)}\b", gargs):
                        rel_guarded_vars.add(vname)
        if rs_starts_with_guard:
            if ".canonicalize(" in body and ".starts_with(" in body:
                for vname in list(tainted_vars.keys()):
                    rel_guarded_vars.add(vname)

        # Check all call sinks (including multiline calls!)
        for rule_id, sev, cwe, sink_tag, call_re, arg_idx, title in call_sinks:
            for sm in call_re.finditer(body):
                open_paren = sm.end() - 1
                raw_args, _ = _extract_balanced_call_args(body, open_paren)
                sink_line = stripped_text.count("\n", 0, scope_offset + sm.start()) + 1
                if lang == "go" and rule_id == "TAINT-GO-CMD-001":
                    target_arg = raw_args
                elif lang == "java" and rule_id == "TAINT-JAVA-CMD-001":
                    target_arg = raw_args
                else:
                    target_arg = _select_sink_arg(raw_args, arg_idx)

                # If Go filepath.Rel guarded the var specifically for path sink
                local_env = tainted_vars
                if sink_tag == "path" and rel_guarded_vars:
                    local_env = {
                        k: (v[0], v[1] | frozenset({"path"}) if k in rel_guarded_vars else v[1])
                        for k, v in tainted_vars.items()
                    }
                # Only treat taint assignment as valid if it appears at or before sink_line (within same scope)
                eligible_env = {k: v for k, v in local_env.items() if v[0] <= sink_line}

                src_line = _expr_has_unsanitized_taint(
                    target_arg, sink_tag, source_re, san_patterns, eligible_env, sink_line
                )
                if src_line is None:
                    continue
                dedup_key = (rule_id, sink_line, rel)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                findings.append(
                    {
                        "rule_id": rule_id,
                        "severity": sev,
                        "cwe": cwe,
                        "title": f"{title} ({rel}:{sink_line})",
                        "file": rel,
                        "line": src_line,
                        "sink_file": rel,
                        "sink_line": sink_line,
                        "scope": scope_name,
                        "source": f"{lang}:{rel}:{src_line}",
                        "call_chain": [f"{rel}:{src_line}", f"{rel}:{sink_line}"],
                        "language": lang,
                    }
                )

        if extra_innerhtml:
            for xm in _JS_INNERHTML_RE.finditer(body):
                rhs = xm.group(1)
                sink_line = stripped_text.count("\n", 0, scope_offset + xm.start()) + 1
                eligible_env = {k: v for k, v in tainted_vars.items() if v[0] <= sink_line}
                src_line = _expr_has_unsanitized_taint(
                    rhs, "html", source_re, san_patterns, eligible_env, sink_line
                )
                if src_line is None:
                    continue
                dedup_key = ("TAINT-JS-XSS-001", sink_line, rel)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                findings.append(
                    {
                        "rule_id": "TAINT-JS-XSS-001",
                        "severity": "medium",
                        "cwe": "CWE-79",
                        "title": f"Potential DOM XSS via tainted innerHTML ({rel}:{sink_line})",
                        "file": rel,
                        "line": src_line,
                        "sink_file": rel,
                        "sink_line": sink_line,
                        "scope": scope_name,
                        "source": f"js_ts:{rel}:{src_line}",
                        "call_chain": [f"{rel}:{src_line}", f"{rel}:{sink_line}"],
                        "language": "js_ts",
                    }
                )
    return findings


def _extract_param_names(raw_params: str) -> list[str]:
    names: list[str] = []
    for part in raw_params.split(","):
        tok = part.strip().split("=")[0].split(":")[0].strip()
        if not tok:
            continue
        # Go params like `cmd string`
        first = tok.split()[0].lstrip("*&...")
        if re.match(r"^[A-Za-z_$][\w$]*$", first):
            names.append(first)
    return names


def _resolve_js_rel(caller_rel: str, spec: str, known_files: set[str]) -> str | None:
    if not spec.startswith("."):
        return None
    base = Path(caller_rel).parent / spec
    candidates = [
        base.as_posix(),
        f"{base.as_posix()}.js",
        f"{base.as_posix()}.ts",
        f"{base.as_posix()}.mjs",
        f"{base.as_posix()}.cjs",
        f"{base.as_posix()}.jsx",
        f"{base.as_posix()}.tsx",
        (base / "index.js").as_posix(),
        (base / "index.ts").as_posix(),
    ]
    norm_known = {Path(p).as_posix(): p for p in known_files}
    for cand in candidates:
        norm = os.path.normpath(cand).replace("\\", "/")
        if norm in norm_known:
            return norm_known[norm]
    return None


def _scan_js_go_cross_file(
    repo: Path,
    *,
    include_tests: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, int]]:
    """Lightweight repo-wide cross-file + function-scoped taint index for JS/TS, Go, Rust, and Java."""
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

    findings: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []

    # 1. Index JS/TS functions that forward a parameter directly into a sink
    js_known = set(files_js.keys())
    js_sink_fns: dict[tuple[str, str], list[tuple[int, str, str, str, int, str]]] = {}
    for rel, text in sorted(files_js.items()):
        lines = text.splitlines()
        for m in _JS_FN_DEF_RE.finditer(text):
            fn_name = m.group(1) or m.group(3)
            raw_params = m.group(2) if m.group(1) else (m.group(4) or "")
            params = _extract_param_names(raw_params)
            if not fn_name or not params:
                continue
            start_line = text.count("\n", 0, m.start()) + 1
            body = "\n".join(lines[start_line - 1 : min(len(lines), start_line + 35)])
            for rule_id, sev, cwe, s_re, title in _JS_SINK_RES:
                for sm in s_re.finditer(body):
                    arg_expr = sm.group(1)
                    for idx, pname in enumerate(params):
                        if re.search(rf"\b{re.escape(pname)}\b", arg_expr):
                            sink_line = start_line + body.count("\n", 0, sm.start())
                            js_sink_fns.setdefault((rel, fn_name), []).append((idx, rule_id, sev, cwe, sink_line, title))

    # Trace JS/TS callers importing those helpers with tainted inputs
    for rel, text in sorted(files_js.items()):
        imported: dict[str, str] = {}
        for im in _JS_IMPORT_SYM_RE.finditer(text):
            raw_syms = im.group(1) or im.group(3) or ""
            spec = im.group(2) or im.group(4) or ""
            target_rel = _resolve_js_rel(rel, spec, js_known)
            if not target_rel:
                continue
            for sym in raw_syms.split(","):
                parts = sym.strip().split(" as ")
                orig = parts[0].strip()
                alias = parts[1].strip() if len(parts) > 1 else orig
                if orig:
                    imported[alias] = f"{target_rel}:{orig}"
                    edges.append({"from": rel, "to": target_rel, "symbol": orig, "lang": "js_ts"})

        for line_idx, line in enumerate(text.splitlines(), start=1):
            if not _JS_SOURCE_RE.search(line):
                continue
            for cm in _CALL_ARG_RE.finditer(line):
                cname, args_str = cm.group(1), cm.group(2)
                fq = imported.get(cname)
                if not fq or not _JS_SOURCE_RE.search(args_str):
                    continue
                target_rel, target_fn = fq.rsplit(":", 1)
                for _pidx, rule_id, sev, cwe, sink_line, title in js_sink_fns.get((target_rel, target_fn), []):
                    findings.append(
                        {
                            "rule_id": rule_id,
                            "severity": sev,
                            "cwe": cwe,
                            "title": f"{title} (cross-file {rel} -> {target_rel}:{target_fn})",
                            "file": rel,
                            "line": line_idx,
                            "sink_file": target_rel,
                            "sink_line": sink_line,
                            "scope": cname,
                            "source": f"js_ts:{rel}:{line_idx}",
                            "call_chain": [f"{rel}:{line_idx}", f"{target_rel}:{target_fn}:{sink_line}"],
                            "language": "js_ts",
                        }
                    )

    # 1b. Same-file JS/TS function-scoped, sanitizer-aware, multiline taint tracking
    js_assign_re = re.compile(r"(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+(?:\n[ \t]+[^;\n]+)*)")
    for rel, text in sorted(files_js.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel,
                text,
                "js_ts",
                _JS_SOURCE_RE,
                _JS_SANITIZER_PATTERNS,
                _JS_CALL_SINKS,
                js_assign_re,
                extra_innerhtml=True,
            )
        )

    # 2. Index Go package-local functions that forward a parameter into a sink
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
            for rule_id, sev, cwe, s_re, title in _GO_SINK_RES:
                for sm in s_re.finditer(body):
                    arg_expr = sm.group(1)
                    for idx, pname in enumerate(params):
                        if re.search(rf"\b{re.escape(pname)}\b", arg_expr):
                            sink_line = start_line + body.count("\n", 0, sm.start())
                            go_sink_fns.setdefault(fn_name, []).append((rel, idx, rule_id, sev, cwe, sink_line, title))

    for rel, text in sorted(files_go.items()):
        for line_idx, line in enumerate(text.splitlines(), start=1):
            if not _GO_SOURCE_RE.search(line):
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

    # 2b. Same-file Go function-scoped, sanitizer-aware, multiline taint tracking
    go_assign_re = re.compile(r"\b([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)?\s*:?=\s*([^;\n]+(?:\n[ \t]+[^;\n]+)*)")
    for rel, text in sorted(files_go.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel,
                text,
                "go",
                _GO_SOURCE_RE,
                _GO_SANITIZER_PATTERNS,
                _GO_CALL_SINKS,
                go_assign_re,
                go_rel_guard=True,
            )
        )

    # 3. Rust starter taint (std::env::args, env::var, axum/actix extractors -> Command::new / fs::File::open / sqlx::query)
    rs_assign_re = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)(?:\s*:\s*[^=]+)?\s*=\s*([^;]+);")
    for rel, text in sorted(files_rs.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel,
                text,
                "rust",
                _RS_SOURCE_RE,
                _RS_SANITIZER_PATTERNS,
                _RS_CALL_SINKS,
                rs_assign_re,
                rs_starts_with_guard=True,
            )
        )

    # 4. Java starter taint (HttpServletRequest / Spring params -> Runtime.exec / executeQuery / new File / sendRedirect)
    java_assign_re = re.compile(r"\b(?:[A-Za-z0-9_<>\[\]]+\s+)?([A-Za-z_]\w*)\s*=\s*([^;]+);")
    for rel, text in sorted(files_java.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel,
                text,
                "java",
                _JAVA_SOURCE_RE,
                _JAVA_SANITIZER_PATTERNS,
                _JAVA_CALL_SINKS,
                java_assign_re,
            )
        )

    return findings, edges[:200], {
        "js_ts": len(files_js),
        "go": len(files_go),
        "rust": len(files_rs),
        "java": len(files_java),
    }


def _infer_url_prefix(node: ast.AST, env_prefixes: dict[str, str]) -> str:
    """String-grammar / URL-prefix abstract domain: infer fixed leading origin/prefix."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return env_prefixes.get(node.id, "")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _infer_url_prefix(node.left, env_prefixes)
    if isinstance(node, ast.JoinedStr) and node.values:
        first = node.values[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
    return ""


def _analyze_python_semantics(tree: ast.Module, rel: str, raw_lines: list[str]) -> list[dict[str, Any]]:
    """Run value-range, URL-prefix, fail-open/except-pass, dead-san, loop-amp, crypto-SM, tool-taint, shadow-dep checks."""
    out: list[dict[str, Any]] = []
    auth_fn_re = re.compile(r"(?i)(?:^|_)(?:auth|verify|check_perm|validate|is_admin|csrf|rate_limit|allow)")
    san_fns = {"html.escape", "markupsafe.escape", "bleach.clean", "shlex.quote", "urllib.parse.quote"}

    def _rec(rule_id: str, sev: str, cwe: str, line: int, title: str, scope: str = "<module>", extra: dict[str, Any] | None = None) -> None:
        item: dict[str, Any] = {
            "rule_id": rule_id,
            "severity": sev,
            "cwe": cwe,
            "title": title,
            "file": rel,
            "scope": scope,
            "source_line": line,
            "source": f"semantic:{rel}:{line}",
            "sink_line": line,
            "sink": rule_id,
            "interprocedural": False,
            "call_chain": [f"{rel}:{scope}:{line}"],
        }
        if extra:
            item.update(extra)
        out.append(item)

    # Track module-level static nonce literals & fixed URL prefixes
    seen_nonces: dict[str, int] = {}
    url_prefixes: dict[str, str] = {}
    num_consts: dict[str, float] = {}
    list_lens: dict[str, int] = {}
    tainted_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        ln = getattr(node, "lineno", 1)

        # 1. Value-range: division by zero, negative timeout, constant OOB index
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            tgt = node.targets[0].id
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (int, float)) and not isinstance(node.value.value, bool):
                num_consts[tgt] = float(node.value.value)
            elif isinstance(node.value, ast.List):
                list_lens[tgt] = len(node.value.elts)
            # 2. String-grammar / URL-prefix abstract domain
            pref = _infer_url_prefix(node.value, url_prefixes)
            if pref:
                url_prefixes[tgt] = pref
            # 6. Alias & copy propagation
            if isinstance(node.value, ast.Name) and node.value.id in tainted_aliases:
                tainted_aliases[tgt] = tainted_aliases[node.value.id]
            elif isinstance(node.value, ast.Call) and any(tok in _dotted_name(node.value.func).lower() for tok in ("call_tool", "mcp_result", "fetch_url", "rag_docs", "retrieve")):
                tainted_aliases[tgt] = _dotted_name(node.value.func)

        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            rhs = node.right
            val = rhs.value if (isinstance(rhs, ast.Constant) and isinstance(rhs.value, (int, float))) else (num_consts.get(rhs.id) if isinstance(rhs, ast.Name) else None)
            if val == 0:
                _rec("SEM-DIVZERO-001", "medium", "CWE-369", ln, "Value-range check proved division/modulo by zero")

        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in list_lens:
            idx_val = node.slice.value if (isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int) and not isinstance(node.slice.value, bool)) else (int(num_consts[node.slice.id]) if isinstance(node.slice, ast.Name) and node.slice.id in num_consts else None)
            if idx_val is not None and (idx_val >= list_lens[node.value.id] or idx_val < -list_lens[node.value.id]):
                _rec("SEM-OOB-001", "medium", "CWE-125", ln, f"Value-range check proved out-of-bounds index {idx_val} on '{node.value.id}' (len={list_lens[node.value.id]})")

        if isinstance(node, ast.Call):
            fn = _dotted_name(node.func)
            for kw in node.keywords:
                if kw.arg == "timeout":
                    kv = kw.value
                    tval: float | int | None = None
                    if isinstance(kv, ast.Constant) and isinstance(kv.value, (int, float)):
                        tval = kv.value
                    elif isinstance(kv, ast.UnaryOp) and isinstance(kv.op, ast.USub) and isinstance(kv.operand, ast.Constant) and isinstance(kv.operand.value, (int, float)):
                        tval = -kv.operand.value
                    elif isinstance(kv, ast.Name):
                        tval = num_consts.get(kv.id)
                    if tval is not None and tval < 0:
                        _rec("SEM-NEG-TIMEOUT-001", "low", "CWE-20", ln, f"Negative timeout value ({tval}) passed to {fn}()")
            # Fixed URL prefix info annotation check vs dynamic host SSRF
            if fn in ("requests.get", "requests.post", "httpx.get") and node.args:
                pref = _infer_url_prefix(node.args[0], url_prefixes)
                if pref.startswith(("https://", "http://")) and "/" in pref[8:]:
                    url_prefixes[f"__safe_call_{ln}"] = pref
            # 9. Crypto protocol state machine: static reused nonce/IV & decrypt-before-verify
            if fn.endswith(("AES.new", "Cipher.new")):
                for kw in node.keywords:
                    if kw.arg in ("nonce", "iv") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bytes, str)):
                        lit = repr(kw.value.value)
                        if lit in seen_nonces:
                            _rec("SEM-CRYPTO-NONCE-001", "high", "CWE-329", ln, f"Static reused {kw.arg} literal across crypto calls (first seen line {seen_nonces[lit]})")
                        else:
                            seen_nonces[lit] = ln
            # 10. Tool-output injection taint into privileged calls
            if fn in ("os.system", "subprocess.run", "eval", "exec", "execute_tool") and node.args:
                a0 = node.args[0]
                if isinstance(a0, ast.Name) and a0.id in tainted_aliases:
                    _rec("ASI-TOOL-TAINT-001", "critical", "CWE-94", ln, f"Untrusted tool/RAG output from '{tainted_aliases[a0.id]}' flows into {fn}()", extra={"owasp_agentic": "ASI01"})
            # 11. Shadow-dependency / dynamic import
            if fn in ("importlib.import_module", "__import__") and node.args and not isinstance(node.args[0], ast.Constant):
                _rec("SUP-SHADOW-DEP-001", "high", "CWE-829", ln, f"Dynamic runtime import via {fn}() invisible to lockfiles")
            if fn in ("eval", "exec") and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) and "import " in node.args[0].value:
                _rec("SUP-SHADOW-DEP-001", "high", "CWE-94", ln, "Dynamic import executed inside eval/exec string")

        # 7. Dead-security-code: discarded sanitizer return value
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            fn = _dotted_name(node.value.func)
            if fn in san_fns:
                _rec("SEM-DEAD-SAN-001", "medium", "CWE-116", ln, f"Return value of sanitizer {fn}() is discarded (dead security code)")

        # 3 & 4. Broad except swallow & fail-open default in auth/verify functions
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_auth_fn = bool(auth_fn_re.search(node.name))
            decrypt_line = 0
            verify_line = 0
            sink_line = 0
            guard_after_sink_line = 0
            for sub in ast.walk(node):
                sln = getattr(sub, "lineno", 1)
                if isinstance(sub, ast.ExceptHandler):
                    is_broad = sub.type is None or _dotted_name(sub.type) in ("Exception", "BaseException")
                    if is_broad and len(sub.body) == 1 and isinstance(sub.body[0], ast.Pass):
                        _rec("SEM-EXCEPT-PASS-001", "medium", "CWE-755", sln, f"Broad except swallows error silently in '{node.name}'", scope=node.name)
                    if is_auth_fn and is_broad and any(isinstance(s, ast.Return) and isinstance(s.value, ast.Constant) and s.value.value is True for s in sub.body):
                        _rec("SEM-FAIL-OPEN-001", "high", "CWE-636", sln, f"Fail-open fallback (returns True on exception) in auth/check function '{node.name}'", scope=node.name)
                if isinstance(sub, ast.Call):
                    sfn = _dotted_name(sub.func)
                    if sfn.endswith("decrypt") and not decrypt_line:
                        decrypt_line = sln
                    elif sfn.endswith(("verify", "compare_digest")) and not verify_line:
                        verify_line = sln
                    if sfn in ("os.system", "subprocess.run", "eval", "exec") and not sink_line:
                        sink_line = sln
                    elif any(tok in sfn.lower() for tok in ("validate_path", "check_auth", "require_auth")) and sink_line and sln > sink_line:
                        guard_after_sink_line = sln
            if decrypt_line and verify_line and decrypt_line < verify_line:
                _rec("SEM-CRYPTO-ORDER-001", "high", "CWE-327", decrypt_line, f"Decrypt (line {decrypt_line}) called before MAC/signature verify (line {verify_line})", scope=node.name)
            if guard_after_sink_line:
                _rec("SEM-POST-SINK-GUARD-001", "high", "CWE-862", guard_after_sink_line, f"Security guard (line {guard_after_sink_line}) runs after sink (line {sink_line})", scope=node.name)

            # 8. Loop-amplification / quadratic nested loop estimator
            for sub in ast.walk(node):
                if isinstance(sub, (ast.For, ast.AsyncFor)):
                    for inner in ast.walk(sub):
                        if inner is not sub and isinstance(inner, (ast.For, ast.AsyncFor)):
                            _rec("SEM-QUAD-LOOP-001", "low", "CWE-407", getattr(sub, "lineno", ln), f"Nested loop inside '{node.name}' may cause O(n^2) amplification on request-sized input", scope=node.name)
                            break
    return out


def mine_sibling_guards(parsed_modules: list[tuple[str, str, ast.Module, list[str], dict[str, str]]]) -> list[dict[str, Any]]:
    """Learn security guards called by >=80% of sibling functions (>=3 funcs) and flag outliers."""
    guard_names = {"require_auth", "check_auth", "check_permission", "validate_origin", "verify_csrf", "enforce_tenant"}
    findings: list[dict[str, Any]] = []
    for rel, _mod, tree, _lines, _imps in parsed_modules:
        fn_guards: list[tuple[str, int, set[str]]] = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                called: set[str] = set()
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        name = _dotted_name(sub.func).rsplit(".", 1)[-1]
                        if name in guard_names:
                            called.add(name)
                fn_guards.append((node.name, node.lineno, called))
        if len(fn_guards) < 3:
            continue
        for g in sorted(guard_names):
            holders = [fn for fn in fn_guards if g in fn[2]]
            missing = [fn for fn in fn_guards if g not in fn[2]]
            if holders and missing and (len(holders) / len(fn_guards)) >= 0.75:
                for mname, mline, _ in missing:
                    findings.append({
                        "rule_id": "SEM-SIBLING-GUARD-001",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "title": f"Sibling outlier '{mname}' omits guard '{g}()' present in {len(holders)}/{len(fn_guards)} siblings",
                        "file": rel,
                        "scope": mname,
                        "source_line": mline,
                        "source": f"sibling-miner:{rel}:{g}",
                        "sink_line": mline,
                        "sink": mname,
                        "interprocedural": False,
                        "call_chain": [f"{rel}:{mname}:{mline}"],
                    })
    return findings


def run_semantic_checks(repo: Path, include_tests: bool = False) -> dict[str, Any]:
    """Run all semantic program-reasoning checks (value-range, URL-prefix, fail-open, dead-san, crypto-SM, siblings, tool-taint, shadow-deps)."""
    py_files = _collect_py_files(repo, include_tests=include_tests)
    parsed_modules: list[tuple[str, str, ast.Module, list[str], dict[str, str]]] = []
    findings: list[dict[str, Any]] = []
    for full, rel in py_files:
        try:
            raw_text = full.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(raw_text, filename=rel)
        except (OSError, SyntaxError):
            continue
        raw_lines = raw_text.splitlines()
        parsed_modules.append((rel, _module_name_from_rel(rel), tree, raw_lines, {}))
        findings.extend(_analyze_python_semantics(tree, rel, raw_lines))
    findings.extend(mine_sibling_guards(parsed_modules))
    return {"schema_version": SCHEMA_VERSION, "repo": repo.name, "files_scanned": len(parsed_modules), "finding_count": len(findings), "findings": findings}


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Deterministic Python AST inter-procedural taint scanner (v2).")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--mode", default="inter", choices=("inter", "intra"), help="Analysis mode (default: inter).")
    parser.add_argument("--max-depth", type=int, default=DEFAULT_MAX_DEPTH, help="Max inter-procedural hop depth (default: 6).")
    parser.add_argument("--semantic", action="store_true", help="Include semantic checks (value-range, fail-open, dead-san, crypto-SM, sibling guards, tool-taint, shadow-deps).")
    parser.add_argument("--out", help="Optional output report path.")
    parser.add_argument("--format", default="json", choices=("json", "sarif"), help="Output report format (default: json).")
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

    report = scan_repo_taint(repo, include_tests=bool(args.include_tests), mode=args.mode, max_depth=args.max_depth)
    if args.semantic:
        sem = run_semantic_checks(repo, include_tests=bool(args.include_tests))
        report["semantic_finding_count"] = sem["finding_count"]
        report["findings"] = _dedupe_findings(report["findings"] + sem["findings"])
        report["finding_count"] = len(report["findings"])
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "sarif":
            script_dir = Path(__file__).resolve().parent
            if str(script_dir) not in sys.path:
                sys.path.insert(0, str(script_dir))
            from export_sarif import build_sarif, to_schema_findings  # noqa: E402

            schema_recs = to_schema_findings(report["findings"], repo.name, skill_source="ast-taint")
            sarif = build_sarif(schema_recs, category="ast-taint")
            out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
        else:
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"AST_TAINT: mode={report['mode']} files={report['files_scanned']} fns={report['functions_indexed']} "
        f"findings={report['finding_count']} syntax_errors={report['syntax_errors_skipped']} suppressed={report['suppressed_count']}"
    )
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

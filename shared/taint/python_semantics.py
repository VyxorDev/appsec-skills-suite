"""Semantic Python AST reasoning checks (value-range, fail-open, crypto SM, siblings)."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .models import SEMANTIC_SANITIZERS, SIBLING_GUARD_NAMES
from .types import SCHEMA_VERSION, _collect_py_files, _dotted_name, _module_name_from_rel

_AUTH_FN_RE = re.compile(r"(?i)(?:^|_)(?:auth|verify|check_perm|validate|is_admin|csrf|rate_limit|allow)")


def _infer_url_prefix(node: ast.AST, env_prefixes: dict[str, str]) -> str:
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
    """Run value-range, URL-prefix, fail-open, dead-san, loop-amp, crypto-SM, tool-taint, and shadow-dep checks."""
    out: list[dict[str, Any]] = []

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

    seen_nonces: dict[str, int] = {}
    url_prefixes: dict[str, str] = {}
    num_consts: dict[str, float] = {}
    list_lens: dict[str, int] = {}
    tainted_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        ln = getattr(node, "lineno", 1)
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            tgt = node.targets[0].id
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (int, float)) and not isinstance(node.value.value, bool):
                num_consts[tgt] = float(node.value.value)
            elif isinstance(node.value, ast.List):
                list_lens[tgt] = len(node.value.elts)
            pref = _infer_url_prefix(node.value, url_prefixes)
            if pref:
                url_prefixes[tgt] = pref
            if isinstance(node.value, ast.Name) and node.value.id in tainted_aliases:
                tainted_aliases[tgt] = tainted_aliases[node.value.id]
            elif isinstance(node.value, ast.Call) and any(
                tok in _dotted_name(node.value.func).lower()
                for tok in ("call_tool", "mcp_result", "fetch_url", "rag_docs", "retrieve")
            ):
                tainted_aliases[tgt] = _dotted_name(node.value.func)

        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            rhs = node.right
            val = rhs.value if (isinstance(rhs, ast.Constant) and isinstance(rhs.value, (int, float))) else (num_consts.get(rhs.id) if isinstance(rhs, ast.Name) else None)
            if val == 0:
                _rec("SEM-DIVZERO-001", "medium", "CWE-369", ln, "Value-range check proved division/modulo by zero")

        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in list_lens:
            idx_val = (
                node.slice.value
                if (isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int) and not isinstance(node.slice.value, bool))
                else (int(num_consts[node.slice.id]) if isinstance(node.slice, ast.Name) and node.slice.id in num_consts else None)
            )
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
            if fn in ("requests.get", "requests.post", "httpx.get") and node.args:
                pref = _infer_url_prefix(node.args[0], url_prefixes)
                if pref.startswith(("https://", "http://")) and "/" in pref[8:]:
                    url_prefixes[f"__safe_call_{ln}"] = pref
            if fn.endswith(("AES.new", "Cipher.new")):
                for kw in node.keywords:
                    if kw.arg in ("nonce", "iv") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bytes, str)):
                        lit = repr(kw.value.value)
                        if lit in seen_nonces:
                            _rec("SEM-CRYPTO-NONCE-001", "high", "CWE-329", ln, f"Static reused {kw.arg} literal across crypto calls (first seen line {seen_nonces[lit]})")
                        else:
                            seen_nonces[lit] = ln
            if fn in ("os.system", "subprocess.run", "eval", "exec", "execute_tool") and node.args:
                a0 = node.args[0]
                if isinstance(a0, ast.Name) and a0.id in tainted_aliases:
                    _rec("ASI-TOOL-TAINT-001", "critical", "CWE-94", ln, f"Untrusted tool/RAG output from '{tainted_aliases[a0.id]}' flows into {fn}()", extra={"owasp_agentic": "ASI01"})
            if fn in ("importlib.import_module", "__import__") and node.args and not isinstance(node.args[0], ast.Constant):
                _rec("SUP-SHADOW-DEP-001", "high", "CWE-829", ln, f"Dynamic runtime import via {fn}() invisible to lockfiles")
            if fn in ("eval", "exec") and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) and "import " in node.args[0].value:
                _rec("SUP-SHADOW-DEP-001", "high", "CWE-94", ln, "Dynamic import executed inside eval/exec string")

        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            fn = _dotted_name(node.value.func)
            if fn in SEMANTIC_SANITIZERS:
                _rec("SEM-DEAD-SAN-001", "medium", "CWE-116", ln, f"Return value of sanitizer {fn}() is discarded (dead security code)")

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_auth_fn = bool(_AUTH_FN_RE.search(node.name))
            decrypt_line = verify_line = sink_line = guard_after_sink_line = 0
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

            for sub in ast.walk(node):
                if isinstance(sub, (ast.For, ast.AsyncFor)):
                    for inner in ast.walk(sub):
                        if inner is not sub and isinstance(inner, (ast.For, ast.AsyncFor)):
                            _rec("SEM-QUAD-LOOP-001", "low", "CWE-407", getattr(sub, "lineno", ln), f"Nested loop inside '{node.name}' may cause O(n^2) amplification on request-sized input", scope=node.name)
                            break
    return out


def mine_sibling_guards(
    parsed_modules: list[tuple[str, str, ast.Module, list[str], dict[str, str]]],
) -> list[dict[str, Any]]:
    """Learn security guards called by >=75% of sibling functions (>=3 funcs) and flag outliers."""
    findings: list[dict[str, Any]] = []
    for rel, _mod, tree, _lines, _imps in parsed_modules:
        fn_guards: list[tuple[str, int, set[str]]] = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                called: set[str] = set()
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        name = _dotted_name(sub.func).rsplit(".", 1)[-1]
                        if name in SIBLING_GUARD_NAMES:
                            called.add(name)
                fn_guards.append((node.name, node.lineno, called))
        if len(fn_guards) < 3:
            continue
        for g in sorted(SIBLING_GUARD_NAMES):
            holders = [fn for fn in fn_guards if g in fn[2]]
            missing = [fn for fn in fn_guards if g not in fn[2]]
            if holders and missing and (len(holders) / len(fn_guards)) >= 0.75:
                for mname, mline, _ in missing:
                    findings.append(
                        {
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
                        }
                    )
    return findings


def run_semantic_checks(repo: Path, include_tests: bool = False) -> dict[str, Any]:
    """Run all semantic program-reasoning checks across Python files in repo."""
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
    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "files_scanned": len(parsed_modules),
        "finding_count": len(findings),
        "findings": findings,
    }

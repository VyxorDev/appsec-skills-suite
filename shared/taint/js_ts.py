"""JS/TS cross-file and function-scoped taint extractor."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .models import JS_CALL_SINKS, JS_SANITIZER_PATTERNS, JS_SINK_RES, JS_SOURCE_RE
from .polyglot_common import _CALL_ARG_RE, _extract_param_names, _scan_scoped_pattern_taint

_JS_FN_DEF_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)"
    r"|(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"
)
_JS_IMPORT_SYM_RE = re.compile(
    r"""import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["']"""
    r"""|(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*["']([^"']+)["']\s*\)"""
)
_JS_ASSIGN_RE = re.compile(r"(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+(?:\n[ \t]+[^;\n]+)*)")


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


def scan_js_ts_taint(files_js: dict[str, str]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Run cross-file and same-file function-scoped taint tracking on JS/TS files."""
    findings: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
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
            for rule_id, sev, cwe, s_re, title in JS_SINK_RES:
                for sm in s_re.finditer(body):
                    arg_expr = sm.group(1)
                    for idx, pname in enumerate(params):
                        if re.search(rf"\b{re.escape(pname)}\b", arg_expr):
                            sink_line = start_line + body.count("\n", 0, sm.start())
                            js_sink_fns.setdefault((rel, fn_name), []).append((idx, rule_id, sev, cwe, sink_line, title))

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
            if not JS_SOURCE_RE.search(line):
                continue
            for cm in _CALL_ARG_RE.finditer(line):
                cname, args_str = cm.group(1), cm.group(2)
                fq = imported.get(cname)
                if not fq or not JS_SOURCE_RE.search(args_str):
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

    for rel, text in sorted(files_js.items()):
        findings.extend(
            _scan_scoped_pattern_taint(
                rel, text, "js_ts", JS_SOURCE_RE, JS_SANITIZER_PATTERNS, JS_CALL_SINKS, _JS_ASSIGN_RE, extra_innerhtml=True
            )
        )
    return findings, edges

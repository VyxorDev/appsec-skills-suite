"""Shared brace/arg parsing and function-scoped taint scanning for non-Python languages."""

from __future__ import annotations

import re
import sys
from typing import Any

from .types import SHARED_DIR

if str(SHARED_DIR) not in sys.path:
    sys.path.insert(0, str(SHARED_DIR))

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
_JS_INNERHTML_RE = re.compile(r"\binnerHTML\s*=\s*([^;\n]+)")
_CALL_ARG_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(([^)\n]*)\)")


def _strip_c_comments(text: str, rel: str) -> str:
    try:
        from comment_stripper import strip_comments_preserve_lines  # noqa: E402

        return strip_comments_preserve_lines(text, rel)
    except ImportError:
        return text


def _find_matching_brace(text: str, open_idx: int) -> int:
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


def _extract_scoped_bodies(text: str, lang: str) -> list[tuple[str, int, str]]:
    hdr_map = {
        "js_ts": _JS_FN_HEADER_RE,
        "go": _GO_FN_HEADER_RE,
        "rust": _RS_FN_HEADER_RE,
        "java": _JAVA_FN_HEADER_RE,
    }
    hdr_re = hdr_map.get(lang)
    if hdr_re is None:
        return [("<module>", 0, text)]

    spans: list[tuple[str, int, int]] = []
    for m in hdr_re.finditer(text):
        open_brace = m.end() - 1
        close_brace = _find_matching_brace(text, open_brace)
        if close_brace <= open_brace:
            continue
        name = next((g for g in m.groups() if g), "<anonymous>")
        spans.append((name, open_brace + 1, close_brace))

    scopes: list[tuple[str, int, str]] = []
    for i, (name, s_start, s_end) in enumerate(spans):
        chars = list(text[s_start:s_end])
        for j, (_, c_start, c_end) in enumerate(spans):
            if i != j and c_start >= s_start and c_end <= s_end:
                _mask_span_preserve_newlines(chars, c_start - s_start, c_end - s_start)
        scopes.append((name, s_start, "".join(chars)))

    mod_chars = list(text)
    for _, s_start, s_end in spans:
        _mask_span_preserve_newlines(mod_chars, s_start, s_end)
    mod_text = "".join(mod_chars)
    if mod_text.strip():
        scopes.append(("<module>", 0, mod_text))
    return scopes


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


def _extract_param_names(raw_params: str) -> list[str]:
    names: list[str] = []
    for part in raw_params.split(","):
        tok = part.strip().split("=")[0].split(":")[0].strip()
        if not tok:
            continue
        first = tok.split()[0].lstrip("*&...")
        if re.match(r"^[A-Za-z_$][\w$]*$", first):
            names.append(first)
    return names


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
    stripped_text = _strip_c_comments(raw_text, rel)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    for scope_name, scope_offset, body in _extract_scoped_bodies(stripped_text, lang):
        tainted_vars: dict[str, tuple[int, frozenset[str]]] = {}
        rel_guarded_vars: set[str] = set()

        if lang == "java" and scope_name != "<module>":
            line_start = stripped_text.count("\n", 0, scope_offset) + 1
            header_slice = stripped_text[max(0, scope_offset - 220) : scope_offset]
            for pm in re.finditer(r"@(?:RequestParam|PathVariable|RequestHeader)(?:\([^)]*\))?\s+[A-Za-z0-9_<>,\[\]]+\s+([A-Za-z_]\w*)", header_slice):
                tainted_vars[pm.group(1)] = (line_start, frozenset())

        for am in assign_re.finditer(body):
            vname, rhs = am.group(1), am.group(2)
            assign_line = stripped_text.count("\n", 0, scope_offset + am.start()) + 1
            san_tags = _inline_sanitized_tags(rhs, san_patterns)
            if source_re.search(rhs):
                tainted_vars[vname] = (assign_line, san_tags)
                continue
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

        if go_rel_guard:
            for gm in re.finditer(r"\bfilepath\.Rel\s*\(", body):
                gargs, _ = _extract_balanced_call_args(body, gm.end() - 1)
                for vname in list(tainted_vars.keys()):
                    if re.search(rf"\b{re.escape(vname)}\b", gargs):
                        rel_guarded_vars.add(vname)
        if rs_starts_with_guard and ".canonicalize(" in body and ".starts_with(" in body:
            rel_guarded_vars.update(tainted_vars.keys())

        for rule_id, sev, cwe, sink_tag, call_re, arg_idx, title in call_sinks:
            for sm in call_re.finditer(body):
                raw_args, _ = _extract_balanced_call_args(body, sm.end() - 1)
                sink_line = stripped_text.count("\n", 0, scope_offset + sm.start()) + 1
                if (lang == "go" and rule_id == "TAINT-GO-CMD-001") or (lang == "java" and rule_id == "TAINT-JAVA-CMD-001"):
                    target_arg = raw_args
                else:
                    target_arg = _select_sink_arg(raw_args, arg_idx)

                local_env = (
                    {k: (v[0], v[1] | frozenset({"path"}) if k in rel_guarded_vars else v[1]) for k, v in tainted_vars.items()}
                    if (sink_tag == "path" and rel_guarded_vars)
                    else tainted_vars
                )
                eligible_env = {k: v for k, v in local_env.items() if v[0] <= sink_line}
                src_line = _expr_has_unsanitized_taint(target_arg, sink_tag, source_re, san_patterns, eligible_env, sink_line)
                if src_line is None or (rule_id, sink_line, rel) in seen:
                    continue
                seen.add((rule_id, sink_line, rel))
                findings.append(
                    {
                        "rule_id": rule_id, "severity": sev, "cwe": cwe,
                        "title": f"{title} ({rel}:{sink_line})", "file": rel, "line": src_line,
                        "sink_file": rel, "sink_line": sink_line, "scope": scope_name,
                        "source": f"{lang}:{rel}:{src_line}",
                        "call_chain": [f"{rel}:{src_line}", f"{rel}:{sink_line}"], "language": lang,
                    }
                )

        if extra_innerhtml:
            for xm in _JS_INNERHTML_RE.finditer(body):
                sink_line = stripped_text.count("\n", 0, scope_offset + xm.start()) + 1
                eligible_env = {k: v for k, v in tainted_vars.items() if v[0] <= sink_line}
                src_line = _expr_has_unsanitized_taint(xm.group(1), "html", source_re, san_patterns, eligible_env, sink_line)
                if src_line is None or ("TAINT-JS-XSS-001", sink_line, rel) in seen:
                    continue
                seen.add(("TAINT-JS-XSS-001", sink_line, rel))
                findings.append(
                    {
                        "rule_id": "TAINT-JS-XSS-001", "severity": "medium", "cwe": "CWE-79",
                        "title": f"Potential DOM XSS via tainted innerHTML ({rel}:{sink_line})",
                        "file": rel, "line": src_line, "sink_file": rel, "sink_line": sink_line,
                        "scope": scope_name, "source": f"js_ts:{rel}:{src_line}",
                        "call_chain": [f"{rel}:{src_line}", f"{rel}:{sink_line}"], "language": "js_ts",
                    }
                )
    return findings

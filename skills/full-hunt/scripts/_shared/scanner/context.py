"""AST/context-aware false-positive suppression for web, Go, Rust, and C/C++ rules."""

from __future__ import annotations

import ast
import re

_JS_STATIC_ARG_RE = re.compile(r"""^(?:__dirname|__filename|['"][^'"${}\n]*['"])$""")
_JS_REL_REDIR_RE = re.compile(r"""^\s*['"]/(?!/)[^'"${}\n]*['"]\s*$""")
_C_STR_LIT_RE = re.compile(r'''^\s*(?:L|u8|u|U)?(?:"(?:\\.|[^"\\])*"\s*)+$''')
_C_CAST_RE = re.compile(r"^\s*\(\s*[^()]+\s*\)\s*")
_GO_STR_LIT_RE = re.compile(r'''^\s*(?:"(?:\\.|[^"\\])*"|`[^`]*`)\s*$''')
_GO_STATIC_BASE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNBOUNDED_PCT_S_RE = re.compile(r"(?<!%)(?<!\d)%s")
_C_SECRET_ARG_RE = re.compile(r"(?i)\b(?:hmac|mac|sig|signature|digest|token|pin|hash|tag|secret|key)\b")
_C_ZERO_ARG_RE = re.compile(r"(?i)\b[A-Za-z0-9_]*(?:key|secret|pass|pwd|token|priv|seed)[A-Za-z0-9_]*\b")
_C_SAFE_MUL_CONST_RE = re.compile(
    r"^\s*(?:sizeof\s*\([^()]*\)|\d+[uUlL]*)(?:\s*\*\s*(?:sizeof\s*\([^()]*\)|\d+[uUlL]*))*\s*$"
)

_CTX_RULES = frozenset(
    {
        "WEB-SSRF-001",
        "WEB-PATH-001",
        "WEB-REDIR-001",
        "WEB-DEBUG-001",
        "WEB-COOKIE-001",
        "WEB-SSTI-001",
        "SYS-PATH-001",
        "SYS-C-CMD-001",
        "CFFI-FMT-001",
        "CFFI-CMD-001",
        "CFFI-BUF-002",
        "CFFI-ALLOC-001",
        "CFFI-CRYPTO-001",
        "CFFI-ZERO-001",
    }
)


def _extract_balanced_args(text: str, open_idx: int) -> tuple[str, int]:
    """Return (inner_args, close_idx) for balanced '(' at open_idx, ignoring strings."""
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
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
        i += 1
    return text[open_idx + 1 :], n - 1


def _split_call_args(args_str: str) -> list[str]:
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


def _extract_call_at_line(
    search_lines: list[str], line_no: int, call_re: re.Pattern[str]
) -> tuple[str, list[str]] | None:
    """Find call matching call_re on line_no and parse balanced args across up to 8 following lines."""
    if not (1 <= line_no <= len(search_lines)):
        return None
    line_text = search_lines[line_no - 1]
    m = call_re.search(line_text)
    if not m:
        return None
    window = "\n".join(search_lines[line_no - 1 : min(len(search_lines), line_no + 8)])
    open_idx = m.end() - 1
    raw_args, _ = _extract_balanced_args(window, open_idx)
    return m.group(0), _split_call_args(raw_args)


def _strip_c_casts(expr: str) -> str:
    cur = expr.strip()
    while True:
        nxt = _C_CAST_RE.sub("", cur, count=1)
        if nxt == cur:
            return cur
        cur = nxt.strip()


def _is_py_static_path_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.Name) and node.id in ("__file__",):
        return True
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Attribute) and fn.attr == "dirname":
            return len(node.args) == 1 and _is_py_static_path_expr(node.args[0])
        if isinstance(fn, ast.Name) and fn.id == "Path":
            return all(_is_py_static_path_expr(a) for a in node.args)
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        return _is_py_static_path_expr(node.value)
    return False


def _suppress_c_hit(rule_id: str, active_lines: list[str], line_no: int) -> bool:
    if rule_id == "CFFI-FMT-001":
        line_text = active_lines[line_no - 1] if 0 <= line_no - 1 < len(active_lines) else ""
        if re.search(r"\b(?:printf|fprintf|snprintf|syslog)\s*\(\s*(?:const\s+)?(?:char|FILE|int)\b", line_text):
            return True
        parsed = _extract_call_at_line(
            active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:printf|fprintf|snprintf|syslog)\s*\(")
        )
        if not parsed:
            return False
        call_head, args = parsed
        name = call_head.split("(", 1)[0].strip()
        fmt_idx = {"printf": 0, "fprintf": 1, "syslog": 1, "snprintf": 2}.get(name, 0)
        if fmt_idx < len(args):
            fmt_arg = _strip_c_casts(args[fmt_idx]).strip()
            if fmt_arg.startswith("(") and fmt_arg.endswith(")"):
                fmt_arg = fmt_arg[1:-1].strip()
            if _C_STR_LIT_RE.match(fmt_arg):
                return True
        return False
    if rule_id in ("CFFI-CMD-001", "SYS-C-CMD-001"):
        parsed = _extract_call_at_line(
            active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:system|popen|_popen)\s*\(")
        )
        if parsed and parsed[1] and _C_STR_LIT_RE.match(_strip_c_casts(parsed[1][0])):
            return True
        return False
    if rule_id == "CFFI-BUF-002":
        parsed = _extract_call_at_line(
            active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:s?scanf|fscanf)\s*\(")
        )
        if not parsed:
            return True
        call_head, args = parsed
        name = call_head.split("(", 1)[0].strip()
        fmt_idx = 0 if name == "scanf" else 1
        if fmt_idx >= len(args):
            return True
        return not bool(_UNBOUNDED_PCT_S_RE.search(args[fmt_idx]))
    if rule_id == "CFFI-ALLOC-001":
        parsed = _extract_call_at_line(
            active_lines, line_no, re.compile(r"(?<![A-Za-z0-9_.])(?:malloc|calloc|realloc)\s*\(")
        )
        if parsed and parsed[1]:
            size_arg = parsed[1][1] if ("realloc" in parsed[0] and len(parsed[1]) >= 2) else parsed[1][0]
            if _C_SAFE_MUL_CONST_RE.match(size_arg):
                return True
        return False
    if rule_id == "CFFI-CRYPTO-001":
        parsed = _extract_call_at_line(
            active_lines, line_no, re.compile(r"(?i)(?<![A-Za-z0-9_.])(?:memcmp|strncmp)\s*\(")
        )
        if parsed and len(parsed[1]) >= 2:
            return not (_C_SECRET_ARG_RE.search(parsed[1][0]) or _C_SECRET_ARG_RE.search(parsed[1][1]))
        return False
    if rule_id == "CFFI-ZERO-001":
        parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"(?i)(?<![A-Za-z0-9_.])memset\s*\("))
        if parsed and parsed[1]:
            return not bool(_C_ZERO_ARG_RE.search(parsed[1][0]))
        return False
    return False


def _context_suppresses_hit(
    rule_id: str,
    rel: str,
    line_no: int,
    raw_lines: list[str],
    raw_text: str,
    ast_cache: dict[str, tuple[ast.Module | None, set[int]]],
    search_lines: list[str] | None = None,
) -> bool:
    """Suppress provably static/docstring/safe-arg hits for noisy web, Go, Rust, and C/C++ rules."""
    if rule_id not in _CTX_RULES:
        return False
    low = rel.lower()
    active_lines = search_lines if search_lines is not None else raw_lines

    if rule_id == "SYS-PATH-001":
        if low.endswith(".go"):
            parsed = _extract_call_at_line(
                active_lines, line_no, re.compile(r"\b(?:filepath\.Join|os\.Open(?:File)?)\s*\(")
            )
            if parsed:
                call_head, args = parsed
                if call_head.startswith("filepath.Join"):
                    if (
                        args
                        and len(args) >= 2
                        and _GO_STATIC_BASE_RE.match(args[0])
                        and all(_GO_STR_LIT_RE.match(a) for a in args[1:])
                    ):
                        return True
                elif call_head.startswith("os.Open") and args and _GO_STR_LIT_RE.match(args[0]):
                    return True
        elif low.endswith(".rs"):
            parsed = _extract_call_at_line(active_lines, line_no, re.compile(r"\b(?:std::)?fs::File::open\s*\("))
            if parsed and parsed[1] and _GO_STR_LIT_RE.match(parsed[1][0]):
                return True
        return False

    if (rule_id.startswith("CFFI-") or rule_id == "SYS-C-CMD-001") and low.endswith(
        (".c", ".h", ".cpp", ".cc", ".hpp")
    ):
        return _suppress_c_hit(rule_id, active_lines, line_no)

    if low.endswith(".py"):
        if rel not in ast_cache:
            try:
                tree = ast.parse(raw_text, filename=rel)
                doc_lines: set[int] = set()
                for n in ast.walk(tree):
                    if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                        start = getattr(n, "lineno", 0)
                        end = getattr(n, "end_lineno", start) or start
                        doc_lines.update(range(start, end + 1))
                ast_cache[rel] = (tree, doc_lines)
            except SyntaxError:
                ast_cache[rel] = (None, set())
        tree, doc_lines = ast_cache[rel]
        if tree is None:
            return False
        if rule_id in ("WEB-SSRF-001", "WEB-DEBUG-001", "WEB-COOKIE-001", "WEB-SSTI-001") and line_no in doc_lines:
            return True
        if rule_id in ("WEB-PATH-001", "WEB-SSTI-001"):
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno == line_no:
                    if rule_id == "WEB-PATH-001" and node.name == "send_file":
                        return True
                    if rule_id == "WEB-SSTI-001" and node.name == "render_template_string":
                        return True
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or getattr(node, "lineno", 0) != line_no:
                continue
            if rule_id == "WEB-PATH-001" and node.args and all(_is_py_static_path_expr(a) for a in node.args):
                return True
            if rule_id == "WEB-REDIR-001" and node.args:
                arg0 = node.args[0]
                if (
                    isinstance(arg0, ast.Constant)
                    and isinstance(arg0.value, str)
                    and arg0.value.startswith("/")
                    and not arg0.value.startswith("//")
                ):
                    return True
            if rule_id == "WEB-SSRF-001" and node.args:
                url_arg = node.args[0]
                if (
                    isinstance(url_arg, ast.Constant)
                    and isinstance(url_arg.value, str)
                    and url_arg.value.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD")
                    and len(node.args) >= 2
                ):
                    url_arg = node.args[1]
                if (
                    isinstance(url_arg, ast.Constant)
                    and isinstance(url_arg.value, str)
                    and url_arg.value.startswith(("http://", "https://"))
                ):
                    return True
        return False

    if low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        line_text = active_lines[line_no - 1] if 0 <= line_no - 1 < len(active_lines) else ""
        if rule_id == "WEB-PATH-001":
            m = re.search(r"\bpath\.join\s*\(([^()]+)\)", line_text)
            if m:
                parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
                if parts and all(_JS_STATIC_ARG_RE.match(p) for p in parts):
                    return True
        elif rule_id == "WEB-REDIR-001":
            m = re.search(r"\bres\.redirect\s*\(([^()]+)\)", line_text)
            if m and _JS_REL_REDIR_RE.match(m.group(1)):
                return True
    return False

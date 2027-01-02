"""Source identification, sanitizer resolution, path/type guards, and callee lookup."""

from __future__ import annotations

import ast

from .models import LLM_CALL_ATTRS, SANITIZER_TAGS, WEB_REQUEST_ATTRS
from .types import FnInfo, _dotted_name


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
        if fn_name.endswith(".get") and fn_name.startswith(("request.", "req.", "flask.request.", "os.environ")):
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
    if fn_name in imports and imports[fn_name] in SANITIZER_TAGS:
        return SANITIZER_TAGS[imports[fn_name]]
    parts = fn_name.split(".", 1)
    if len(parts) == 2 and parts[0] in imports:
        resolved = f"{imports[parts[0]]}.{parts[1]}"
        if resolved in SANITIZER_TAGS:
            return SANITIZER_TAGS[resolved]
    return None


def _has_keyword_true(call: ast.Call, kw_name: str) -> bool:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _has_safe_yaml_loader(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "Loader" and _dotted_name(kw.value).endswith(("SafeLoader", "CSafeLoader")):
            return True
    return False


def _extract_path_guard_var(test: ast.expr, negated: bool = False) -> tuple[str | None, bool]:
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
    local_key = f"{cur_rel}:{fn_name}"
    if local_key in fn_by_key:
        return local_key
    if fn_name in cur_imports:
        dotted = cur_imports[fn_name]
        if "." in dotted:
            mod, sym = dotted.rsplit(".", 1)
            if (mod, sym) in fn_by_mod_name:
                return fn_by_mod_name[(mod, sym)]
    if "." in fn_name:
        head, tail = fn_name.split(".", 1)
        if head in cur_imports:
            dotted = f"{cur_imports[head]}.{tail}"
            if "." in dotted:
                mod, sym = dotted.rsplit(".", 1)
                if (mod, sym) in fn_by_mod_name:
                    return fn_by_mod_name[(mod, sym)]
    return None

"""Externalized taint model loaders for Python and polyglot languages."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

MODELS_DIR = Path(__file__).resolve().parent


def _load_json(name: str) -> dict[str, Any]:
    return json.loads((MODELS_DIR / name).read_text(encoding="utf-8"))


_PY_MODELS = _load_json("python_models.json")
_POLY_MODELS = _load_json("polyglot_models.json")

WEB_REQUEST_ATTRS: frozenset[str] = frozenset(_PY_MODELS["web_request_attrs"])
LLM_CALL_ATTRS: frozenset[str] = frozenset(_PY_MODELS["llm_call_attrs"])
SANITIZER_TAGS: dict[str, frozenset[str]] = {
    k: frozenset(v) for k, v in _PY_MODELS["sanitizer_tags"].items()
}
SEMANTIC_SANITIZERS: frozenset[str] = frozenset(_PY_MODELS["semantic_sanitizers"])
SIBLING_GUARD_NAMES: frozenset[str] = frozenset(_PY_MODELS["sibling_guard_names"])


def _compile_lang_model(
    spec: dict[str, Any],
) -> tuple[
    re.Pattern[str],
    tuple[tuple[re.Pattern[str], frozenset[str]], ...],
    tuple[tuple[str, str, str, str, re.Pattern[str], int, str], ...],
    tuple[tuple[str, str, str, re.Pattern[str], str], ...],
]:
    source_re = re.compile(spec["source_pattern"])
    sanitizers = tuple(
        (re.compile(item["pattern"]), frozenset(item["tags"])) for item in spec["sanitizers"]
    )
    call_sinks = tuple(
        (
            s["rule_id"],
            s["severity"],
            s["cwe"],
            s["sink_tag"],
            re.compile(s["pattern"]),
            int(s["arg_index"]),
            s["title"],
        )
        for s in spec["call_sinks"]
    )
    cross_sinks = tuple(
        (
            s["rule_id"],
            s["severity"],
            s["cwe"],
            re.compile(s["pattern"]),
            s["title"],
        )
        for s in spec.get("cross_file_sinks", [])
    )
    return source_re, sanitizers, call_sinks, cross_sinks


JS_SOURCE_RE, JS_SANITIZER_PATTERNS, JS_CALL_SINKS, JS_SINK_RES = _compile_lang_model(_POLY_MODELS["js_ts"])
GO_SOURCE_RE, GO_SANITIZER_PATTERNS, GO_CALL_SINKS, GO_SINK_RES = _compile_lang_model(_POLY_MODELS["go"])
RS_SOURCE_RE, RS_SANITIZER_PATTERNS, RS_CALL_SINKS, _ = _compile_lang_model(_POLY_MODELS["rust"])
JAVA_SOURCE_RE, JAVA_SANITIZER_PATTERNS, JAVA_CALL_SINKS, _ = _compile_lang_model(_POLY_MODELS["java"])

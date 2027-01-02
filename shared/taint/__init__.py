"""Modular AST and polyglot taint analysis subpackage."""

from __future__ import annotations

from .cli import main
from .models import LLM_CALL_ATTRS, SANITIZER_TAGS, WEB_REQUEST_ATTRS
from .python_ast import scan_python_file, scan_repo_taint
from .python_semantics import mine_sibling_guards, run_semantic_checks
from .types import (
    DEFAULT_MAX_DEPTH,
    EXCLUDED_DIRS,
    IGNORE_DIRECTIVE_RE,
    MAX_EDGES_PER_FN,
    MAX_FILES,
    MAX_FILE_BYTES,
    MAX_FUNCTIONS,
    MAX_ITERATIONS,
    SCHEMA_VERSION,
    SEVERITY_RANK,
    FnInfo,
    FnSummary,
    ParamSink,
    TaintState,
    _dedupe_findings,
)

__all__ = [
    "DEFAULT_MAX_DEPTH",
    "EXCLUDED_DIRS",
    "FnInfo",
    "FnSummary",
    "IGNORE_DIRECTIVE_RE",
    "LLM_CALL_ATTRS",
    "MAX_EDGES_PER_FN",
    "MAX_FILES",
    "MAX_FILE_BYTES",
    "MAX_FUNCTIONS",
    "MAX_ITERATIONS",
    "ParamSink",
    "SANITIZER_TAGS",
    "SCHEMA_VERSION",
    "SEVERITY_RANK",
    "TaintState",
    "WEB_REQUEST_ATTRS",
    "main",
    "mine_sibling_guards",
    "run_semantic_checks",
    "scan_python_file",
    "scan_repo_taint",
]

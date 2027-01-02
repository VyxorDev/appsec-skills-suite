#!/usr/bin/env python3
"""Backward-compatible facade for shared.taint (AST inter-procedural taint analyzer v2)."""

from __future__ import annotations

import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from taint import (  # noqa: E402
    DEFAULT_MAX_DEPTH,
    EXCLUDED_DIRS,
    IGNORE_DIRECTIVE_RE,
    LLM_CALL_ATTRS,
    MAX_EDGES_PER_FN,
    MAX_FILES,
    MAX_FILE_BYTES,
    MAX_FUNCTIONS,
    MAX_ITERATIONS,
    SANITIZER_TAGS,
    SCHEMA_VERSION,
    SEVERITY_RANK,
    WEB_REQUEST_ATTRS,
    FnInfo,
    FnSummary,
    ParamSink,
    TaintState,
    _dedupe_findings,
    main,
    mine_sibling_guards,
    run_semantic_checks,
    scan_python_file,
    scan_repo_taint,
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

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Backward-compatible facade for shared.scanner (multi-stack rule-pack scanner)."""

from __future__ import annotations

import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from scanner import (  # noqa: E402
    AI_STEERING_BASENAMES,
    CACHE_SCHEMA_VERSION,
    CONFIG_EXTENSIONS,
    DEFAULT_EXCLUDED_DIRS,
    DEFAULT_FILE_TIMEOUT_SEC,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_TEST_FILE_GLOBS,
    HUNK_HEADER_RE,
    IGNORE_DIRECTIVE_RE,
    PR_TEST_FUNC_DELETE_RE,
    PR_TEST_SKIP_ADD_RE,
    RAW_SCAN_RULE_IDS,
    RULE_PACKS_DIR,
    SCHEMA_VERSION,
    SEVERITY_RANK,
    SYMBOL_PATTERNS,
    _CTX_RULES,
    _check_inline_suppression,
    _collect_files,
    _compile_rule,
    _compute_diff_changed_lines,
    _context_suppresses_hit,
    _evaluate_pr_guard,
    _extract_balanced_args,
    _extract_call_at_line,
    _find_symbol,
    _is_ai_steering_file,
    _is_binary,
    _is_py_static_path_expr,
    _is_test_path,
    _line_matches_diff,
    _load_baseline_entries,
    _load_baseline_fps,
    _load_known_fps,
    _load_rule_packs,
    _load_scan_cache,
    _make_snippet,
    _matches_any_glob,
    _parse_inline_ignore,
    _parse_unified_diff,
    _rules_digest,
    _run_git_diff,
    _save_scan_cache,
    _split_call_args,
    _strip_c_casts,
    _strip_dot_slash,
    _to_findings,
    _write_baseline,
    compute_fp_v1,
    main,
    scan_repo,
)

__all__ = [
    "AI_STEERING_BASENAMES",
    "CACHE_SCHEMA_VERSION",
    "CONFIG_EXTENSIONS",
    "DEFAULT_EXCLUDED_DIRS",
    "DEFAULT_FILE_TIMEOUT_SEC",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_TEST_FILE_GLOBS",
    "HUNK_HEADER_RE",
    "IGNORE_DIRECTIVE_RE",
    "PR_TEST_FUNC_DELETE_RE",
    "PR_TEST_SKIP_ADD_RE",
    "RAW_SCAN_RULE_IDS",
    "RULE_PACKS_DIR",
    "SCHEMA_VERSION",
    "SEVERITY_RANK",
    "SYMBOL_PATTERNS",
    "compute_fp_v1",
    "main",
    "scan_repo",
]

if __name__ == "__main__":
    raise SystemExit(main())

"""Unified CLI dispatch package for appsec-skills-suite."""

from __future__ import annotations

import sys

from .commands import (
    _cmd_attest,
    _cmd_audit,
    _cmd_baseline,
    _cmd_check_csp,
    _cmd_clone_scan,
    _cmd_dev_audit,
    _cmd_diff_risk,
    _cmd_doctor,
    _cmd_export_vectors,
    _cmd_fuzz_rules,
    _cmd_hotspots,
    _cmd_init,
    _cmd_learn_fp,
    _cmd_lsp,
    _cmd_mcp_drift,
    _cmd_mutate_rules,
    _cmd_rule,
    _cmd_sarif_diff,
    _cmd_serve,
    _cmd_stego_scan,
    _cmd_validate_rules,
    _cmd_watch,
)
from .common import (
    APP_NAME,
    COMMAND_REGISTRY,
    EXIT_CODE_MATRIX,
    VERSION,
    CommandSpec,
    _dispatch_module,
    _ensure_shared_on_path,
    _resolve_shared_dir,
    _utf8_stdio,
)
from .parser import _cmd_completions, _print_help
from .render import _cmd_aggregate, _cmd_consensus, _cmd_dna, _cmd_exit_codes, _cmd_explain, _cmd_heatmap, _cmd_list

_HANDLERS = {
    "list": _cmd_list,
    "doctor": _cmd_doctor,
    "init": _cmd_init,
    "audit": _cmd_audit,
    "baseline": _cmd_baseline,
    "attest": _cmd_attest,
    "sarif-diff": _cmd_sarif_diff,
    "watch": _cmd_watch,
    "validate-rules": _cmd_validate_rules,
    "fuzz-rules": _cmd_fuzz_rules,
    "mcp-drift": _cmd_mcp_drift,
    "rule": _cmd_rule,
    "completions": _cmd_completions,
    "explain": _cmd_explain,
    "aggregate": _cmd_aggregate,
    "lsp": _cmd_lsp,
    "dev-audit": _cmd_dev_audit,
    "export-vectors": _cmd_export_vectors,
    "serve": _cmd_serve,
    "hotspots": _cmd_hotspots,
    "check-csp": _cmd_check_csp,
    "diff-risk": _cmd_diff_risk,
    "stego-scan": _cmd_stego_scan,
    "heatmap": _cmd_heatmap,
    "learn-fp": _cmd_learn_fp,
    "mutate-rules": _cmd_mutate_rules,
    "consensus": _cmd_consensus,
    "dna": _cmd_dna,
    "clone-scan": _cmd_clone_scan,
    "exit-codes": _cmd_exit_codes,
}


def main_mcp(argv: list[str] | None = None) -> int:
    """Direct entrypoint for `appsec-mcp` with zero wrapper stdout overhead."""
    args = list(sys.argv[1:] if argv is None else argv)
    return _dispatch_module("mcp-serve", args)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # Preserve raw clean stdout framing for stdio JSON-RPC 2.0 MCP & LSP servers.
    if args and args[0] == "mcp-serve":
        return _dispatch_module("mcp-serve", args[1:])
    if args and args[0] == "lsp":
        return _cmd_lsp(args[1:])

    _utf8_stdio()

    if not args or args[0] in ("-h", "--help"):
        _print_help()
        return 0

    cmd = args[0]
    rest = args[1:]

    if cmd in ("-V", "--version"):
        print(f"{APP_NAME} {VERSION}")
        return 0

    handler = _HANDLERS.get(cmd)
    if handler is not None:
        return handler(rest)

    if cmd == "mcp":
        return _dispatch_module("mcp-audit", rest)

    if cmd in COMMAND_REGISTRY:
        return _dispatch_module(cmd, rest)

    print(f"ERROR: unknown subcommand '{cmd}'. Run 'appsec --help' for usage.", file=sys.stderr)
    return 2


__all__ = [
    "APP_NAME",
    "COMMAND_REGISTRY",
    "CommandSpec",
    "EXIT_CODE_MATRIX",
    "VERSION",
    "_ensure_shared_on_path",
    "_resolve_shared_dir",
    "main",
    "main_mcp",
]

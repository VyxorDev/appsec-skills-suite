"""Modular CLI command handlers."""

from __future__ import annotations

from .audit import _cmd_attest, _cmd_audit, _cmd_sarif_diff, _write_attestation
from .baseline import _cmd_baseline, _cmd_learn_fp
from .bom import _cmd_doctor, _cmd_init
from .mcp import _cmd_lsp, _cmd_mcp_drift, _cmd_serve
from .rules import _cmd_export_vectors, _cmd_fuzz_rules, _cmd_mutate_rules, _cmd_rule, _cmd_validate_rules
from .scan import _cmd_check_csp, _cmd_clone_scan, _cmd_dev_audit, _cmd_diff_risk, _cmd_hotspots, _cmd_stego_scan, _cmd_watch

__all__ = [
    "_cmd_attest",
    "_cmd_audit",
    "_cmd_baseline",
    "_cmd_check_csp",
    "_cmd_clone_scan",
    "_cmd_dev_audit",
    "_cmd_diff_risk",
    "_cmd_doctor",
    "_cmd_export_vectors",
    "_cmd_fuzz_rules",
    "_cmd_hotspots",
    "_cmd_init",
    "_cmd_learn_fp",
    "_cmd_lsp",
    "_cmd_mcp_drift",
    "_cmd_mutate_rules",
    "_cmd_rule",
    "_cmd_sarif_diff",
    "_cmd_serve",
    "_cmd_stego_scan",
    "_cmd_validate_rules",
    "_cmd_watch",
    "_write_attestation",
]

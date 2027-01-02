"""Shared CLI registry, path resolution, hashing, and lazy module dispatch helpers."""

from __future__ import annotations

import hashlib
import json
import runpy
import sys
from pathlib import Path
from typing import NamedTuple

VERSION = "4.0.0"
APP_NAME = "appsec-skills-suite"


class CommandSpec(NamedTuple):
    module: str
    category: str
    description: str


COMMAND_REGISTRY: dict[str, CommandSpec] = {
    "scan": CommandSpec(
        "scan_rules.py",
        "SAST & PR Guard",
        "Multi-stack rule scanner with baseline, diff, PR-guard, and policy support.",
    ),
    "taint": CommandSpec(
        "ast_taint.py",
        "Deep SAST",
        "Python AST inter-procedural source-to-sink taint analyzer (v2).",
    ),
    "secrets": CommandSpec(
        "scan_secrets.py",
        "Secrets",
        "Signature + Shannon entropy secrets scanner with strict redaction.",
    ),
    "ide-audit": CommandSpec(
        "audit_agent_configs.py",
        "AI Supply Chain",
        "Zero-click IDE and coding-agent config backdoor scanner.",
    ),
    "mcp-audit": CommandSpec(
        "mcp_audit.py",
        "AI Supply Chain",
        "OWASP MCP03 tool poisoning and SHA-256 pinning auditor.",
    ),
    "mcp-serve": CommandSpec(
        "mcp_server.py",
        "MCP Server",
        "Strict stdio JSON-RPC 2.0 MCP server (zero extra stdout output).",
    ),
    "deps": CommandSpec(
        "check_deps.py",
        "Supply Chain",
        "Slopsquatting, typosquatting, binding.gyp, and lifecycle-hook checker.",
    ),
    "reachability": CommandSpec(
        "dep_reachability.py",
        "Supply Chain",
        "Static dependency reachability analyzer with CycloneDX 1.7 Auto-VEX.",
    ),
    "nhi-audit": CommandSpec(
        "audit_nhi.py",
        "Identity / NHI",
        "Non-Human Identity inventory, blast-radius, and over-privilege auditor.",
    ),
    "map-posture": CommandSpec(
        "map_frameworks.py",
        "Compliance",
        "OWASP Agentic Top 10 (2026 ASI01-ASI10) + NIST SP 800-218A posture mapper.",
    ),
    "workflows": CommandSpec(
        "audit_workflows.py",
        "CI/CD",
        "Deep GitHub Actions supply-chain and pwn-request auditor.",
    ),
    "api-audit": CommandSpec(
        "audit_api_contracts.py",
        "API Security",
        "OpenAPI 3.x and GraphQL SDL contract linter.",
    ),
    "iac-audit": CommandSpec(
        "audit_iac.py",
        "Infrastructure",
        "Dockerfile, Compose, Kubernetes, and Terraform auditor.",
    ),
    "aibom": CommandSpec(
        "generate_aibom.py",
        "BOM / Compliance",
        "CycloneDX 1.7 AI/ML-BOM generator.",
    ),
    "cbom": CommandSpec(
        "generate_cbom.py",
        "BOM / Compliance",
        "CycloneDX 1.7 CBOM and post-quantum readiness scanner.",
    ),
    "provenance": CommandSpec(
        "generate_provenance.py",
        "BOM / Compliance",
        "Provenance and VEX document generator (pass-through).",
    ),
    "posture": CommandSpec(
        "audit_repo_posture.py",
        "Governance",
        "OpenSSF-inspired 0-100 repository security posture scorer.",
    ),
    "licenses": CommandSpec(
        "audit_licenses.py",
        "Governance",
        "SPDX license inventory and copyleft policy scanner.",
    ),
    "autofix": CommandSpec(
        "autofix.py",
        "Remediation",
        "Dry-run-by-default safe patch proposer.",
    ),
    "threat-model": CommandSpec(
        "generate_threat_model.py",
        "Synthesis",
        "Unified attack-surface and STRIDE/ASI threat model dossier.",
    ),
    "profile": CommandSpec(
        "target_profiler.py",
        "Pipeline",
        "Stack/archetype profiler and deterministic command planner.",
    ),
    "triage": CommandSpec(
        "triage_queue.py",
        "Pipeline",
        "1-card small-model micro-triage queue with resumable state.",
    ),
    "gates": CommandSpec(
        "check_gates.py",
        "Pipeline",
        "Mechanical pipeline stage-gate enforcer.",
    ),
    "sarif": CommandSpec(
        "export_sarif.py",
        "Reporting",
        "Schema-gated OASIS SARIF 2.1.0 exporter.",
    ),
    "validate-finding": CommandSpec(
        "validate_finding.py",
        "Validation",
        "Finding JSON Draft 2020-12 schema validator.",
    ),
    "validate-skill": CommandSpec(
        "validate_skill.py",
        "Validation",
        "AAIF SKILL.md frontmatter and reference-path linter.",
    ),
    "policy-check": CommandSpec(
        "policy_loader.py",
        "Governance",
        "Validate .appsec.toml policy file and print normalized summary.",
    ),
    "strip-comments": CommandSpec(
        "comment_stripper.py",
        "Utility",
        "Line-preserving comment stripper on a target file or stdin.",
    ),
    "benchmark": CommandSpec(
        "benchmark.py",
        "Validation",
        "Rule-pack precision/recall benchmark harness against a golden TP/FP corpus.",
    ),
}

EXIT_CODE_MATRIX: dict[str, str] = {
    "0": "clean / pass (no threshold violations or drift)",
    "1": "runtime, I/O, schema, or invalid CLI argument error",
    "2": "policy or security threshold fail (--fail-on, --check, --fail-on-cve, --fail-on-new)",
    "3": "drift, expired baseline (--strict), or integrity/tamper mismatch",
}

META_COMMANDS: tuple[str, ...] = (
    "list",
    "doctor",
    "init",
    "audit",
    "baseline",
    "attest",
    "sarif-diff",
    "watch",
    "validate-rules",
    "fuzz-rules",
    "mcp-drift",
    "rule",
    "completions",
    "lsp",
    "aggregate",
    "explain",
    "exit-codes",
)


def _utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _resolve_shared_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def _resolve_repo_root() -> Path:
    return _resolve_shared_dir().parent


def _detect_install_mode() -> str:
    root = _resolve_repo_root()
    if (root / ".git").exists() and (root / "skills").is_dir():
        return "repo-checkout"
    return "installed-package"


def _ensure_shared_on_path() -> Path:
    shared_dir = _resolve_shared_dir()
    shared_str = str(shared_dir)
    if shared_str not in sys.path:
        sys.path.insert(0, shared_str)
    return shared_dir


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _canonical_json_bytes(obj: dict[str, object]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _dispatch_module(subcmd: str, remaining_args: list[str]) -> int:
    spec = COMMAND_REGISTRY[subcmd]
    shared_dir = _resolve_shared_dir()
    target_path = shared_dir / spec.module
    if not target_path.is_file():
        print(f"ERROR: module not found: {target_path}", file=sys.stderr)
        return 1

    shared_str = str(shared_dir)
    if shared_str not in sys.path:
        sys.path.insert(0, shared_str)

    old_argv = sys.argv
    sys.argv = [f"appsec {subcmd}", *remaining_args]
    try:
        runpy.run_path(str(target_path), run_name="__main__")
        return 0
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        print(str(code), file=sys.stderr)
        return 1
    finally:
        sys.argv = old_argv

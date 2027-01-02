#!/usr/bin/env python3
"""Unified zero-dependency CLI entrypoint for VyxorDev/appsec-skills-suite (v3.0.1).

Uses lazy dispatch so startup (`--help`, `--version`, `list`) never eagerly imports
the 29 underlying engine modules.
"""

from __future__ import annotations

import argparse
import json
import runpy
import sys
from pathlib import Path
from typing import NamedTuple

VERSION = "3.0.1"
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


def _utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _resolve_shared_dir() -> Path:
    return Path(__file__).resolve().parent / "shared"


def _detect_install_mode() -> str:
    root = Path(__file__).resolve().parent
    if (root / ".git").exists() and (root / "skills").is_dir():
        return "repo-checkout"
    return "installed-package"


def _print_help() -> None:
    lines = [
        f"usage: appsec <subcommand> [args...]",
        "",
        f"{APP_NAME} v{VERSION} — Unified zero-dependency AppSec CLI",
        "",
        "Meta commands:",
        "  --version, -V       Print version and exit",
        "  list [--json]       List all 29 subcommands grouped by category",
        "  doctor [--json]     Run non-destructive environment diagnostics",
        "  init [options]      Generate MCP config (antigravity/claude/cursor) or GitHub Action workflow",
        "",
        "Engine subcommands (pass --help after any subcommand for native flags):",
    ]
    max_len = max(len(k) for k in COMMAND_REGISTRY)
    for name, spec in COMMAND_REGISTRY.items():
        lines.append(f"  {name:<{max_len}}  [{spec.category}] {spec.description}")
    print("\n".join(lines))


def _cmd_list(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec list", description="List all 29 CLI subcommands.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    args = parser.parse_args(argv)

    if args.json:
        payload = {
            "name": APP_NAME,
            "version": VERSION,
            "count": len(COMMAND_REGISTRY),
            "commands": [
                {
                    "command": name,
                    "module": spec.module,
                    "category": spec.category,
                    "description": spec.description,
                }
                for name, spec in COMMAND_REGISTRY.items()
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0

    grouped: dict[str, list[tuple[str, CommandSpec]]] = {}
    for name, spec in COMMAND_REGISTRY.items():
        grouped.setdefault(spec.category, []).append((name, spec))

    print(f"{APP_NAME} v{VERSION} ({len(COMMAND_REGISTRY)} modules)")
    for category, items in grouped.items():
        print(f"\n{category}:")
        for name, spec in items:
            print(f"  {name:<18} {spec.module:<26} {spec.description}")
    return 0


def _cmd_doctor(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec doctor", description="Run non-destructive environment diagnostics.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    args = parser.parse_args(argv)

    shared_dir = _resolve_shared_dir()
    packs_dir = shared_dir / "rule_packs"
    schema_path = shared_dir / "finding-schema.json"

    py_ok = sys.version_info >= (3, 11)
    pack_files = sorted(packs_dir.glob("*.json")) if packs_dir.is_dir() else []
    rule_count = 0
    for pf in pack_files:
        try:
            data = json.loads(pf.read_text(encoding="utf-8"))
            if isinstance(data, list):
                rule_count += len(data)
        except (OSError, json.JSONDecodeError):
            pass

    schema_ok = False
    if schema_path.is_file():
        try:
            json.loads(schema_path.read_text(encoding="utf-8"))
            schema_ok = True
        except (OSError, json.JSONDecodeError):
            schema_ok = False

    missing_modules = [
        spec.module for spec in COMMAND_REGISTRY.values() if not (shared_dir / spec.module).is_file()
    ]
    healthy = py_ok and len(pack_files) > 0 and rule_count > 0 and schema_ok and not missing_modules

    report = {
        "name": APP_NAME,
        "version": VERSION,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "python_ok": py_ok,
        "install_mode": _detect_install_mode(),
        "shared_dir": shared_dir.as_posix(),
        "rule_packs_count": len(pack_files),
        "rules_count": rule_count,
        "finding_schema_readable": schema_ok,
        "registered_modules": len(COMMAND_REGISTRY),
        "missing_modules": missing_modules,
        "status": "ok" if healthy else "error",
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"DOCTOR: status={report['status']} version={VERSION} "
            f"python={report['python_version']} mode={report['install_mode']} "
            f"packs={len(pack_files)} rules={rule_count} "
            f"schema_ok={schema_ok} modules={len(COMMAND_REGISTRY) - len(missing_modules)}/{len(COMMAND_REGISTRY)}"
        )
        if missing_modules:
            print(f"MISSING_MODULES: {', '.join(missing_modules)}", file=sys.stderr)
    return 0 if healthy else 1


def _build_mcp_config(launcher: str) -> dict[str, object]:
    if launcher == "uvx":
        cmd = "uvx"
        args = ["--from", APP_NAME, "appsec-mcp"]
    elif launcher == "pipx":
        cmd = "pipx"
        args = ["run", "--spec", APP_NAME, "appsec-mcp"]
    else:
        cmd = "appsec-mcp"
        args = []
    return {
        "mcpServers": {
            APP_NAME: {
                "command": cmd,
                "args": args,
                "env": {
                    "PYTHONUTF8": "1",
                    "PYTHONUNBUFFERED": "1",
                },
            }
        }
    }


_GHA_WORKFLOW_TEMPLATE = f"""name: AppSec Scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  appsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - id: appsec
        uses: VyxorDev/appsec-skills-suite@v{VERSION}
        with:
          target: .
          fail-on: high
          sarif-output: appsec-results.sarif
          pr-comments-output: pr-comments.json
      - if: always()
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: ${{{{ steps.appsec.outputs.sarif-path }}}}
"""


def _cmd_init(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="appsec init",
        description="Generate copy-paste MCP client config or GitHub Actions workflow.",
    )
    parser.add_argument(
        "--target",
        default="antigravity",
        choices=("antigravity", "claude", "cursor", "gha", "all"),
        help="Integration target to generate (default: antigravity).",
    )
    parser.add_argument(
        "--use",
        default="uvx",
        choices=("uvx", "pipx", "appsec-mcp"),
        help="MCP launcher binary for generated client configs (default: uvx).",
    )
    parser.add_argument(
        "--out",
        default=".",
        help="Directory where files are written when --write is set (default: .).",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write generated starter files under --out instead of only printing.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print generated artifact metadata and content as JSON.",
    )
    args = parser.parse_args(argv)

    mcp_json = json.dumps(_build_mcp_config(args.use), indent=2) + "\n"
    targets: dict[str, tuple[str, str]] = {
        "antigravity": ("mcp_config.json", mcp_json),
        "claude": (".mcp.json", mcp_json),
        "cursor": (".cursor/mcp.json", mcp_json),
        "gha": (".github/workflows/appsec.yml", _GHA_WORKFLOW_TEMPLATE),
    }

    selected = list(targets.keys()) if args.target == "all" else [args.target]
    out_root = Path(args.out).resolve()
    emitted: list[dict[str, str]] = []
    for key in selected:
        rel_path, content = targets[key]
        if args.write:
            dest = out_root / rel_path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8", newline="\n")
        emitted.append({"target": key, "path": rel_path, "content": content})

    if args.json:
        print(
            json.dumps(
                {
                    "name": APP_NAME,
                    "version": VERSION,
                    "launcher": args.use,
                    "wrote_files": bool(args.write),
                    "artifacts": emitted,
                },
                indent=2,
            )
        )
        return 0

    for item in emitted:
        action = "WROTE" if args.write else "TEMPLATE"
        print(f"# [{action}] {item['target']} -> {item['path']}")
        print(item["content"].rstrip())
    return 0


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


def main_mcp(argv: list[str] | None = None) -> int:
    """Direct entrypoint for `appsec-mcp` with zero wrapper stdout overhead."""
    args = list(sys.argv[1:] if argv is None else argv)
    return _dispatch_module("mcp-serve", args)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # Preserve raw clean stdout framing for stdio JSON-RPC 2.0 MCP server.
    if args and args[0] == "mcp-serve":
        return _dispatch_module("mcp-serve", args[1:])

    _utf8_stdio()

    if not args or args[0] in ("-h", "--help"):
        _print_help()
        return 0

    cmd = args[0]
    rest = args[1:]

    if cmd in ("-V", "--version"):
        print(f"{APP_NAME} {VERSION}")
        return 0

    if cmd == "list":
        return _cmd_list(rest)

    if cmd == "doctor":
        return _cmd_doctor(rest)

    if cmd == "init":
        return _cmd_init(rest)

    if cmd == "mcp":
        return _dispatch_module("mcp-audit", rest)

    if cmd in COMMAND_REGISTRY:
        return _dispatch_module(cmd, rest)

    print(f"ERROR: unknown subcommand '{cmd}'. Run 'appsec --help' for usage.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

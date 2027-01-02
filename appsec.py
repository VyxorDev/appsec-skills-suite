#!/usr/bin/env python3
"""Unified zero-dependency CLI entrypoint for VyxorDev/appsec-skills-suite (v3.2.0).

Uses lazy dispatch so startup (`--help`, `--version`, `list`) never eagerly imports
the 29 underlying engine modules.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import runpy
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

VERSION = "3.2.0"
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
        "  init [options]      Generate MCP config, GHA workflow, or tailored .appsec.toml (--target policy)",
        "  audit [options]     Run scan + taint + secrets + workflows, dedupe, emit SARIF/HTML/JSON + attestation",
        "  baseline audit      Inspect baseline entries for expiry warnings, owners, and reasons",
        "  attest verify       Verify a SHA-256/HMAC audit attestation manifest and locked hashes",
        "  sarif-diff          Diff two SARIF 2.1.0 files (new/fixed/persisting + MTTR stats)",
        "  watch               Lightweight mtime watcher re-scanning modified files as you code",
        "  validate-rules      Validate built-in packs and custom .appsec.toml rules (+ ReDoS check)",
        "  fuzz-rules          Mutate rule fixtures (case/ws/comments/quotes/CRLF) to detect brittle regexes",
        "  mcp-drift           Verify local/repo MCP config files against committed mcp-tools.lock.json",
        "  rule new            Scaffold a custom rule JSON entry + paired vulnerable/patched fixtures",
        "  completions         Generate zero-dep bash, zsh, or powershell tab-completion scripts",
        "  lsp                 Zero-dep stdio LSP server emitting inline diagnostics & code actions",
        "  aggregate           Merge multi-repo SARIF/posture JSONs into org score & Markdown/CSV leaderboard",
        "  explain <RULE_ID>   Print rule regex, CWE, guard, remediation hint, and minimal repro snippet",
        "  dev-audit           Audit local .git/hooks, .envrc, .npmrc, and pip.conf",
        "  export-vectors      Export all rules + TP/FP fixtures as portable JSON test vectors",
        "  serve --local       Loopback-only (127.0.0.1) HTTP interactive review viewer",
        "  hotspots            Rank top-5 code-churn x finding-density hotspot files",
        "  check-csp           Offline Content-Security-Policy evaluator (string/HTML/file)",
        "  diff-risk           Score PR git diff by blast radius (auth/crypto/CI/removed guards)",
        "  stego-scan          Flag high-entropy encoded payloads hidden in .md/.svg/.png assets",
        "  heatmap             Emit Mermaid trust-boundary crossing heatmap (DB/FS/Shell/LLM)",
        "  learn-fp            Suggest safe rule-narrowing guards from resolved baselines",
        "  mutate-rules        Score rule evasion resistance via synthetic alias/wrap mutations",
        "  consensus           Boost finding confidence where independent engines agree",
        "  dna                 Emit deterministic repo security-DNA fingerprint summary",
        "  clone-scan          Hash normalized AST function shapes for vendored-clone matching",
        "  exit-codes [--json] Print standardized deterministic exit-code matrix (0/1/2/3)",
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


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _canonical_json_bytes(obj: dict[str, object]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _generate_tailored_policy(repo: Path) -> str:
    """Auto-detect repo languages and noisy directories and emit a tailored .appsec.toml."""
    skip_walk = {".git", "__pycache__", ".appsec-cache"}
    ext_counts: dict[str, int] = {}
    found_dirs: set[str] = set()
    candidate_excludes = (
        ("node_modules", "node_modules/**"),
        (".venv", ".venv/**"),
        ("venv", "venv/**"),
        ("dist", "dist/**"),
        ("build", "build/**"),
        ("target", "target/**"),
        ("vendor", "vendor/**"),
        ("docs", "docs/**"),
        ("evals", "evals/**"),
        ("tests", "tests/**"),
        ("test", "test/**"),
        ("__tests__", "__tests__/**"),
    )
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        rel_dir = Path(dirpath).relative_to(repo).as_posix()
        for d in dirnames:
            dl = d.lower()
            if rel_dir == "." and dl in {c[0] for c in candidate_excludes}:
                found_dirs.add(dl)
        dirnames[:] = [d for d in dirnames if d.lower() not in skip_walk and d.lower() not in {"node_modules", ".venv", "venv", "target", "dist", "build"}]
        for fname in filenames:
            ext = Path(fname).suffix.lower()
            if ext:
                ext_counts[ext] = ext_counts.get(ext, 0) + 1

    excludes = [glob for name, glob in candidate_excludes if name in found_dirs]
    if not excludes:
        excludes = ["vendor/**", "dist/**", "build/**"]

    langs: list[str] = []
    if ext_counts.get(".py"):
        langs.append("python")
    if any(ext_counts.get(e) for e in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        langs.append("js_ts")
    if ext_counts.get(".go"):
        langs.append("go")
    if ext_counts.get(".rs"):
        langs.append("rust")
    if ext_counts.get(".java"):
        langs.append("java")
    if any(ext_counts.get(e) for e in (".c", ".h", ".cpp", ".cc", ".hpp")):
        langs.append("c_cpp")

    lang_comment = ", ".join(langs) if langs else "general"
    excl_lines = ", ".join(f'"{e}"' for e in excludes)
    lines = [
        f"# Auto-generated by appsec init --target policy (detected: {lang_comment})",
        "[scan]",
        f"exclude_paths = [{excl_lines}]",
        'fail_on = "high"',
        "",
        "[baseline]",
        "max_age_days = 90",
        "require_reason = true",
        "require_owner = true",
        "",
        "[licenses]",
        'deny = ["GPL-3.0-only", "AGPL-3.0-only"]',
        "warn_unknown = true",
        "",
        "[posture]",
        "max_unmitigated_critical = 0",
        'enabled_frameworks = ["owasp-agentic-2026", "nist-ai-ssdf"]',
        "",
        "[severity_overrides]",
        '# "SYS-GO-READ-001" = "medium"',
    ]
    if "python" in langs:
        lines.extend([
            "",
            "# [[custom_rules]]",
            '# id = "ORG-PY-EVAL-001"',
            '# title = "Disallow dynamic eval()"',
            '# severity = "high"',
            '# regex = "\\\\beval\\\\s*\\\\("',
            '# globs = ["*.py"]',
            '# remediation = "Use ast.literal_eval() or explicit parsing."',
        ])
    elif "js_ts" in langs:
        lines.extend([
            "",
            "# [[custom_rules]]",
            '# id = "ORG-JS-DOCWRITE-001"',
            '# title = "Disallow document.write()"',
            '# severity = "medium"',
            '# regex = "\\\\bdocument\\\\.write\\\\s*\\\\("',
            '# globs = ["*.js", "*.ts", "*.jsx", "*.tsx"]',
            '# remediation = "Use textContent or safe DOM APIs."',
        ])
    return "\n".join(lines) + "\n"


_GITLAB_CI_TEMPLATE = """stages:
  - security

appsec_audit:
  stage: security
  image: python:3.12-slim
  script:
    - pip install --no-cache-dir appsec-skills-suite
    - appsec audit --repo . --format sarif --out gl-appsec-report.sarif --fail-on high
  artifacts:
    when: always
    paths:
      - gl-appsec-report.sarif
"""

_BITBUCKET_CI_TEMPLATE = """pipelines:
  default:
    - step:
        name: AppSec Audit
        image: python:3.12-slim
        script:
          - pip install --no-cache-dir appsec-skills-suite
          - appsec audit --repo . --format sarif --out appsec-results.sarif --fail-on high
        artifacts:
          - appsec-results.sarif
"""

_AZDO_CI_TEMPLATE = """trigger:
  - main

pool:
  vmImage: ubuntu-latest

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.12'
  - script: |
      pip install --no-cache-dir appsec-skills-suite
      appsec audit --repo . --format junit --out appsec-junit.xml --fail-on high
    displayName: Run AppSec Audit
  - task: PublishTestResults@2
    condition: always()
    inputs:
      testResultsFormat: JUnit
      testResultsFiles: appsec-junit.xml
"""


def _cmd_init(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="appsec init",
        description="Generate copy-paste MCP client config, CI workflow (gha/gitlab/bitbucket/azdo), or tailored .appsec.toml.",
    )
    parser.add_argument(
        "--target",
        default="antigravity",
        choices=("antigravity", "claude", "cursor", "gha", "gitlab", "bitbucket", "azdo", "policy", "all"),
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
        "--repo",
        default=".",
        help="Target repository directory inspected for --target policy (default: .).",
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
        "gitlab": (".gitlab-ci.yml", _GITLAB_CI_TEMPLATE),
        "bitbucket": ("bitbucket-pipelines.yml", _BITBUCKET_CI_TEMPLATE),
        "azdo": ("azure-pipelines.yml", _AZDO_CI_TEMPLATE),
    }

    if args.target == "policy":
        policy_repo = Path(args.repo).resolve()
        if not policy_repo.is_dir():
            print(f"ERROR: repo directory not found: {policy_repo}", file=sys.stderr)
            return 1
        targets["policy"] = (".appsec.toml", _generate_tailored_policy(policy_repo))

    selected = ["antigravity", "claude", "cursor", "gha"] if args.target == "all" else [args.target]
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


def _ensure_shared_on_path() -> Path:
    shared_dir = _resolve_shared_dir()
    shared_str = str(shared_dir)
    if shared_str not in sys.path:
        sys.path.insert(0, shared_str)
    return shared_dir


def _write_attestation(
    attest_path: Path,
    *,
    repo_name: str,
    report_path: Path,
    checks_run: list[str],
    counts_by_sev: dict[str, int],
    counts_by_src: dict[str, int],
    total: int,
    baseline_path: Path | None = None,
    policy_path: Path | None = None,
    hmac_key_env: str = "",
) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema_version": "1.0.0",
        "tool": APP_NAME,
        "tool_version": VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "repo": repo_name,
        "report_path": report_path.name,
        "report_sha256": _sha256_file(report_path),
        "checks_run": list(checks_run),
        "counts": {
            "total": total,
            "by_severity": counts_by_sev,
            "by_source": counts_by_src,
        },
    }
    if baseline_path and baseline_path.is_file():
        payload["baseline_path"] = baseline_path.name
        payload["baseline_sha256"] = _sha256_file(baseline_path)
    if policy_path and policy_path.is_file():
        payload["policy_path"] = policy_path.name
        payload["policy_sha256"] = _sha256_file(policy_path)
    if hmac_key_env:
        secret = os.environ.get(hmac_key_env, "")
        if not secret:
            raise ValueError(f"HMAC key env var {hmac_key_env!r} is empty or unset.")
        payload["hmac_key_env"] = hmac_key_env
        payload["hmac_sha256"] = hmac.new(
            secret.encode("utf-8"), _canonical_json_bytes(payload), hashlib.sha256
        ).hexdigest()
    payload["manifest_sha256"] = _sha256_bytes(_canonical_json_bytes(payload))
    attest_path.parent.mkdir(parents=True, exist_ok=True)
    attest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    return payload


def _cmd_audit(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="appsec audit",
        description="Run scan + taint + secrets + workflows in one pass, dedupe overlapping hits, and emit SARIF/HTML/JSON.",
    )
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", required=True, help="Output report path (.sarif, .html, .xml, .md, or .json).")
    parser.add_argument("--format", default="sarif", choices=("sarif", "html", "junit", "md", "json"), help="Output format (default: sarif).")
    parser.add_argument("--packs", default="auto", help="Comma-separated rule packs or 'auto'.")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON path (fp_v1).")
    parser.add_argument("--policy", default="", help="Optional .appsec.toml policy file.")
    parser.add_argument("--include-tests", action="store_true", help="Include test/spec files.")
    parser.add_argument("--jobs", type=int, default=1, help="Parallel worker threads for rule scan (0 = auto).")
    parser.add_argument("--cache", action="store_true", help="Enable incremental hash cache under <repo>/.appsec-cache/.")
    parser.add_argument("--no-cache", action="store_true", help="Disable incremental cache.")
    parser.add_argument("--timings", action="store_true", help="Print scan timing telemetry.")
    parser.add_argument("--blame-owners", action="store_true", help="Enrich findings with git-blame last commit authors.")
    parser.add_argument("--step-summary", action="store_true", help="Append Markdown summary table to $GITHUB_STEP_SUMMARY.")
    parser.add_argument("--max-findings", type=int, default=-1, help="Noise-budget ratchet: exit 2 only if total merged findings > N.")
    parser.add_argument("--strict", action="store_true", help="Exit 3 if expired/invalid baseline entries exist.")
    parser.add_argument("--attest", default="", help="Optional path to emit a signed SHA-256 audit attestation manifest.")
    parser.add_argument("--hmac-key-env", default="", help="Optional env var name containing HMAC-SHA256 signing key for --attest.")
    parser.add_argument(
        "--fail-on",
        default=None,
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds severity threshold (default: policy fail_on or none).",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    _ensure_shared_on_path()
    from ast_taint import scan_repo_taint  # noqa: E402
    from audit_workflows import audit_workflow_text  # noqa: E402
    from export_sarif import (  # noqa: E402
        SEVERITY_RANK,
        build_html_report,
        build_junit_xml,
        build_markdown_report,
        build_sarif,
        dedupe_findings,
        enrich_blame_owners,
        to_schema_findings,
    )
    from policy_loader import load_policy  # noqa: E402
    from scan_rules import (  # noqa: E402
        _collect_files,
        _load_baseline_entries,
        _load_rule_packs,
        _matches_any_glob,
        _to_findings,
        scan_repo,
    )
    from scan_secrets import scan_repo_secrets  # noqa: E402

    try:
        policy_path = Path(args.policy).resolve() if args.policy else (repo / ".appsec.toml")
        policy = load_policy(policy_path)
        baseline_path = Path(args.baseline).resolve() if args.baseline else None
        baseline_fps, expired_baseline = _load_baseline_entries(str(baseline_path) if baseline_path else None, policy_baseline=policy.get("baseline"))

        rel_files = _collect_files(repo, None)
        excl = policy["scan"]["exclude_paths"]
        if excl:
            rel_files = [r for r in rel_files if not _matches_any_glob(r, excl)]

        rules = _load_rule_packs(args.packs, None)
        if policy["custom_rules"]:
            rules.extend(policy["custom_rules"])

        cache_dir = (repo / ".appsec-cache").resolve() if (args.cache and not args.no_cache) else None
        telemetry: dict[str, object] = {}
        cands, suppressed = scan_repo(
            repo,
            repo.name,
            rel_files,
            rules,
            set(),
            include_tests=bool(args.include_tests),
            baseline_fps=baseline_fps,
            jobs=int(args.jobs),
            cache_dir=cache_dir,
            telemetry_out=telemetry,
        )
        if policy["severity_overrides"]:
            for c in cands:
                if c["rule_id"] in policy["severity_overrides"]:
                    c["severity"] = policy["severity_overrides"][c["rule_id"]]
        scan_recs = _to_findings(cands, repo.name)

        taint_rep = scan_repo_taint(repo, include_tests=bool(args.include_tests))
        taint_recs = to_schema_findings(taint_rep["findings"], repo.name, skill_source="ast-taint")

        sec_findings, _ = scan_repo_secrets(repo, include_tests=bool(args.include_tests))
        sec_recs = to_schema_findings(sec_findings, repo.name, skill_source="scan-secrets", default_category="hardcoded-secret")

        wf_findings: list[dict[str, object]] = []
        wf_dir = repo / ".github" / "workflows"
        if wf_dir.is_dir():
            for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
                if wf.is_file() and not wf.is_symlink():
                    rel_wf = wf.relative_to(repo).as_posix()
                    wf_findings.extend(audit_workflow_text(wf.read_text(encoding="utf-8", errors="replace"), rel_wf))
        wf_recs = to_schema_findings(wf_findings, repo.name, skill_source="audit-workflows", default_category="ci-workflow")

        raw_total = len(scan_recs) + len(taint_recs) + len(sec_recs) + len(wf_recs)
        merged = dedupe_findings(scan_recs + taint_recs + sec_recs + wf_recs)
        if args.blame_owners:
            merged = enrich_blame_owners(merged, repo)
        deduped_count = raw_total - len(merged)

        by_sev: dict[str, int] = {}
        by_src: dict[str, int] = {
            "scan": len(scan_recs),
            "taint": len(taint_recs),
            "secrets": len(sec_recs),
            "workflows": len(wf_recs),
        }
        for rec in merged:
            sv = str(rec.get("severity", "medium")).lower()
            by_sev[sv] = by_sev.get(sv, 0) + 1

        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "sarif":
            report_obj = build_sarif(merged, category=f"{APP_NAME}-audit")
            out_path.write_text(json.dumps(report_obj, indent=2) + "\n", encoding="utf-8")
        elif args.format == "html":
            html_text = build_html_report(
                merged,
                repo_name=repo.name,
                title=f"AppSec Unified Audit — {repo.name}",
                metadata={"raw_hits": raw_total, "deduped": deduped_count, "suppressed": suppressed},
            )
            out_path.write_text(html_text, encoding="utf-8")
        elif args.format == "junit":
            out_path.write_text(build_junit_xml(merged, suite_name=f"{APP_NAME}-audit"), encoding="utf-8")
        elif args.format == "md":
            out_path.write_text(build_markdown_report(merged, title=f"AppSec Audit — {repo.name}"), encoding="utf-8")
        else:
            json_obj = {
                "schema_version": "1.0.0",
                "repo": repo.name,
                "checks_run": ["scan", "taint", "secrets", "workflows"],
                "raw_count": raw_total,
                "deduped_count": deduped_count,
                "expired_baseline_count": len(expired_baseline),
                "finding_count": len(merged),
                "by_severity": by_sev,
                "by_source": by_src,
                "suppressed_count": suppressed,
                "findings": merged,
                "timings": telemetry,
            }
            out_path.write_text(json.dumps(json_obj, indent=2) + "\n", encoding="utf-8")

        if args.step_summary:
            sum_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
            if sum_path:
                sp = Path(sum_path)
                sp.parent.mkdir(parents=True, exist_ok=True)
                with sp.open("a", encoding="utf-8") as fh:
                    fh.write(build_markdown_report(merged, title=f"AppSec Audit — {repo.name}"))

        if args.attest:
            att = _write_attestation(
                Path(args.attest).resolve(),
                repo_name=repo.name,
                report_path=out_path,
                checks_run=["scan", "taint", "secrets", "workflows"],
                counts_by_sev=by_sev,
                counts_by_src=by_src,
                total=len(merged),
                baseline_path=baseline_path,
                policy_path=policy_path if policy_path.is_file() else None,
                hmac_key_env=args.hmac_key_env.strip(),
            )
            print(f"ATTESTED: manifest_sha256={att['manifest_sha256']} out={Path(args.attest).resolve()}")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"AUDIT: repo={repo.name} scan={by_src['scan']} taint={by_src['taint']} "
        f"secrets={by_src['secrets']} workflows={by_src['workflows']} "
        f"deduped={deduped_count} total={len(merged)} format={args.format} out={out_path}"
    )
    if args.timings and telemetry:
        print(f"TIMINGS: total_ms={telemetry.get('total_ms')} cache_hits={telemetry.get('cache_hits')} cache_misses={telemetry.get('cache_misses')}")

    effective_fail = args.fail_on if args.fail_on is not None else (policy["scan"]["fail_on"] or "none")
    if effective_fail != "none":
        threshold = SEVERITY_RANK[effective_fail]
        if any(SEVERITY_RANK.get(str(r.get("severity", "info")).lower(), 0) >= threshold for r in merged):
            return 2
    if args.max_findings >= 0 and len(merged) > args.max_findings:
        print(f"RATCHET_FAIL: findings={len(merged)} max_findings={args.max_findings}", file=sys.stderr)
        return 2
    if args.strict and expired_baseline:
        print(f"STRICT_DRIFT: expired_baseline_count={len(expired_baseline)}", file=sys.stderr)
        return 3
    return 0


def _cmd_baseline(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: appsec baseline audit --baseline <path> [--warn-days 30] [--json] [--fail-on-expired] [--fail-on-expiring]")
        return 0
    if argv[0] != "audit":
        print(f"ERROR: unknown baseline subcommand {argv[0]!r} (expected 'audit').", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(
        prog="appsec baseline audit",
        description="Inspect baseline entries for expiry warnings, owners, and reasons.",
    )
    parser.add_argument("--baseline", required=True, help="Path to baseline JSON file.")
    parser.add_argument("--warn-days", type=int, default=30, help="Warn when entry expires within N days (default: 30).")
    parser.add_argument("--as-of", default="", help="Optional ISO reference date (YYYY-MM-DD) for deterministic checks.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument("--webhook-format", default="none", choices=("none", "slack", "generic"), help="Emit Slack or generic webhook JSON payload for expiring/expired entries.")
    parser.add_argument("--fail-on-expired", action="store_true", help="Exit 2 if any entry is expired.")
    parser.add_argument("--fail-on-expiring", action="store_true", help="Exit 2 if any entry is expired or nearing expiration.")
    args = parser.parse_args(argv[1:])

    bpath = Path(args.baseline).resolve()
    if not bpath.is_file():
        print(f"ERROR: baseline file not found: {bpath}", file=sys.stderr)
        return 1
    try:
        data = json.loads(bpath.read_text(encoding="utf-8"))
        today = datetime.date.fromisoformat(args.as_of.strip()[:10]) if args.as_of.strip() else datetime.date.today()
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    entries_out: list[dict[str, object]] = []
    counts = {"active": 0, "expiring_soon": 0, "expired": 0, "no_expiry": 0, "missing_reason": 0, "missing_owner": 0}
    for entry in data.get("entries", []):
        if not isinstance(entry, dict):
            continue
        owner = str(entry.get("owner") or "").strip()
        reason = str(entry.get("reason") or "").strip()
        exp_raw = str(entry.get("expires_at") or "").strip()
        days_left: int | None = None
        status = "no_expiry"
        if exp_raw:
            try:
                exp_date = datetime.date.fromisoformat(exp_raw[:10])
                days_left = (exp_date - today).days
                if days_left < 0:
                    status = "expired"
                elif days_left <= args.warn_days:
                    status = "expiring_soon"
                else:
                    status = "active"
            except ValueError:
                status = "expired"
        counts[status] += 1
        warnings: list[str] = []
        if not reason:
            counts["missing_reason"] += 1
            warnings.append("missing_reason")
        if not owner:
            counts["missing_owner"] += 1
            warnings.append("missing_owner")
        if status == "expired":
            warnings.append("expired")
        elif status == "expiring_soon":
            warnings.append(f"expires_in_{days_left}d")
        entries_out.append({
            "rule_id": entry.get("rule_id", ""),
            "file": entry.get("file", ""),
            "line": entry.get("line", 0),
            "owner": owner,
            "reason": reason,
            "expires_at": exp_raw,
            "days_to_expiry": days_left,
            "status": status,
            "warnings": warnings,
        })

    report = {
        "schema_version": "1.0.0",
        "baseline": bpath.name,
        "as_of": today.isoformat(),
        "warn_days": args.warn_days,
        "summary": counts,
        "total": len(entries_out),
        "entries": entries_out,
    }
    if args.webhook_format != "none":
        alert_items = [e for e in entries_out if e["status"] in ("expired", "expiring_soon")]
        lines_txt = [f"- `{e['rule_id']}` `{e['file']}:{e['line']}` ({e['status']}, days={e['days_to_expiry']}, owner={e['owner'] or 'unset'})" for e in alert_items]
        msg = f"AppSec baseline expiry alert: {len(alert_items)} item(s) expired or expiring within {args.warn_days}d.\n" + "\n".join(lines_txt)
        if args.webhook_format == "slack":
            payload_out: dict[str, object] = {"text": msg, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": msg}}]}
        else:
            payload_out = {"event": "baseline_expiry", "count": len(alert_items), "warn_days": args.warn_days, "items": alert_items, "message": msg}
        print(json.dumps(payload_out, indent=2))
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"BASELINE_AUDIT: total={report['total']} active={counts['active']} "
            f"expiring_soon={counts['expiring_soon']} expired={counts['expired']} "
            f"no_expiry={counts['no_expiry']} missing_reason={counts['missing_reason']} missing_owner={counts['missing_owner']}"
        )
        for item in entries_out:
            if item["warnings"]:
                d_str = f"{item['days_to_expiry']}d" if item["days_to_expiry"] is not None else "n/a"
                print(
                    f"  [{item['status'].upper()}] {item['rule_id']} {item['file']}:{item['line']} "
                    f"days={d_str} owner={item['owner'] or '<unset>'} reason={item['reason'] or '<unset>'} "
                    f"warnings={','.join(item['warnings'])}"
                )
    if args.fail_on_expired and counts["expired"] > 0:
        return 2
    if args.fail_on_expiring and (counts["expired"] > 0 or counts["expiring_soon"] > 0):
        return 2
    return 0


def _cmd_attest(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: appsec attest verify --manifest <path> [--report <path>] [--baseline <path>] [--policy <path>] [--require-checks a,b] [--hmac-key-env VAR]")
        return 0
    if argv[0] != "verify":
        print(f"ERROR: unknown attest subcommand {argv[0]!r} (expected 'verify').", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(
        prog="appsec attest verify",
        description="Verify SHA-256/HMAC audit attestation manifest and locked inputs.",
    )
    parser.add_argument("--manifest", required=True, help="Path to attestation manifest JSON.")
    parser.add_argument("--report", default="", help="Optional report file path (defaults to sibling manifest report_path).")
    parser.add_argument("--baseline", default="", help="Optional baseline file to verify against baseline_sha256.")
    parser.add_argument("--policy", default="", help="Optional policy file to verify against policy_sha256.")
    parser.add_argument("--require-checks", default="", help="Comma-separated check names required in checks_run.")
    parser.add_argument("--hmac-key-env", default="", help="Env var holding HMAC-SHA256 verification key.")
    args = parser.parse_args(argv[1:])

    mpath = Path(args.manifest).resolve()
    if not mpath.is_file():
        print(f"ERROR: manifest not found: {mpath}", file=sys.stderr)
        return 1
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: invalid manifest JSON: {exc}", file=sys.stderr)
        return 1

    errors: list[str] = []
    recorded_manifest_sha = str(manifest.get("manifest_sha256") or "")
    body_no_sha = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    if not recorded_manifest_sha or _sha256_bytes(_canonical_json_bytes(body_no_sha)) != recorded_manifest_sha:
        errors.append("manifest_sha256 mismatch (manifest tampered)")

    hmac_env = args.hmac_key_env.strip() or str(manifest.get("hmac_key_env") or "")
    if "hmac_sha256" in manifest:
        secret = os.environ.get(hmac_env, "") if hmac_env else ""
        if not secret:
            errors.append(f"missing HMAC key in env var {hmac_env!r}")
        else:
            body_no_sig = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "hmac_sha256")}
            expected_sig = hmac.new(
                secret.encode("utf-8"), _canonical_json_bytes(body_no_sig), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected_sig, str(manifest["hmac_sha256"])):
                errors.append("hmac_sha256 verification failed")

    report_path = Path(args.report).resolve() if args.report else (mpath.parent / str(manifest.get("report_path") or ""))
    if not report_path.is_file():
        errors.append(f"report file missing: {report_path}")
    elif _sha256_file(report_path) != str(manifest.get("report_sha256") or ""):
        errors.append(f"report_sha256 mismatch for {report_path.name}")

    if args.baseline:
        bp = Path(args.baseline).resolve()
        if not bp.is_file():
            errors.append(f"baseline file missing: {bp}")
        elif _sha256_file(bp) != str(manifest.get("baseline_sha256") or ""):
            errors.append(f"baseline_sha256 mismatch for {bp.name}")

    if args.policy:
        pp = Path(args.policy).resolve()
        if not pp.is_file():
            errors.append(f"policy file missing: {pp}")
        elif _sha256_file(pp) != str(manifest.get("policy_sha256") or ""):
            errors.append(f"policy_sha256 mismatch for {pp.name}")

    if args.require_checks:
        req = {c.strip() for c in args.require_checks.split(",") if c.strip()}
        ran = {str(c) for c in manifest.get("checks_run", [])}
        missing = sorted(req - ran)
        if missing:
            errors.append(f"required checks skipped: {','.join(missing)}")

    if errors:
        print(f"ATTEST_VERIFY_FAIL: {len(errors)} error(s)", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2
    print(f"ATTEST_VERIFY_PASS: manifest={mpath.name} report={report_path.name} checks={','.join(manifest.get('checks_run', []))}")
    return 0


EXIT_CODE_MATRIX: dict[str, str] = {
    "0": "clean / pass (no threshold violations or drift)",
    "1": "runtime, I/O, schema, or invalid CLI argument error",
    "2": "policy or security threshold fail (--fail-on, --check, --fail-on-cve, --fail-on-new)",
    "3": "drift, expired baseline (--strict), or integrity/tamper mismatch",
}


def _cmd_exit_codes(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec exit-codes", description="Print standardized exit-code matrix.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)
    if args.json:
        print(json.dumps({"schema_version": "1.0.0", "exit_codes": EXIT_CODE_MATRIX}, indent=2))
        return 0
    for code, desc in EXIT_CODE_MATRIX.items():
        print(f"  {code}: {desc}")
    return 0


def _cmd_sarif_diff(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec sarif-diff", description="Compare two SARIF 2.1.0 reports for new, fixed, and persisting findings.")
    parser.add_argument("--old", required=True, help="Baseline SARIF 2.1.0 file.")
    parser.add_argument("--new", required=True, help="Current SARIF 2.1.0 file.")
    parser.add_argument("--history", default="", help="Optional trend history JSON file for MTTR tracking.")
    parser.add_argument("--now", default="", help="Optional ISO timestamp for deterministic MTTR calculation.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument("--fail-on-new", action="store_true", help="Exit 2 if any newly introduced finding exists.")
    args = parser.parse_args(argv)

    old_p, new_p = Path(args.old).resolve(), Path(args.new).resolve()
    if not old_p.is_file() or not new_p.is_file():
        print(f"ERROR: SARIF file not found: {old_p} or {new_p}", file=sys.stderr)
        return 1
    _ensure_shared_on_path()
    from export_sarif import diff_sarif_reports  # noqa: E402

    try:
        old_data = json.loads(old_p.read_text(encoding="utf-8"))
        new_data = json.loads(new_p.read_text(encoding="utf-8"))
        hist_p = Path(args.history).resolve() if args.history else None
        diff = diff_sarif_reports(old_data, new_data, history_path=hist_p, now_iso=args.now.strip() or None)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(diff, indent=2))
    else:
        mttr_s = f"{diff['mttr_hours']:.2f}h" if diff["mttr_hours"] is not None else "n/a"
        print(f"SARIF_DIFF: new={diff['new_count']} fixed={diff['fixed_count']} persisting={diff['persisting_count']} mttr={mttr_s}")
        for item in diff["new"][:10]:
            print(f"  [NEW] {item['ruleId']} {item['file']}:{item['line']}")
        for item in diff["fixed"][:10]:
            print(f"  [FIXED] {item['ruleId']} {item['file']}:{item['line']}")
    return 2 if (args.fail_on_new and diff["new_count"] > 0) else 0


def _cmd_watch(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec watch", description="Lightweight mtime watcher re-scanning modified files.")
    parser.add_argument("--repo", default=".", help="Target repository directory (default: .).")
    parser.add_argument("--packs", default="auto", help="Comma-separated rule packs or 'auto'.")
    parser.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds (default: 1.0).")
    parser.add_argument("--once", action="store_true", help="Run a single baseline scan cycle and exit.")
    parser.add_argument("--max-cycles", type=int, default=0, help="Stop after N poll cycles (0 = run until Ctrl+C).")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    rules = _load_rule_packs(args.packs, None)

    def _snapshot() -> dict[str, int]:
        snap: dict[str, int] = {}
        for rel in _collect_files(repo, None):
            full = repo / rel
            try:
                snap[rel] = full.stat().st_mtime_ns
            except OSError:
                continue
        return snap

    prev = _snapshot()
    cands, _ = scan_repo(repo, repo.name, sorted(prev.keys()), rules, set())
    print(f"WATCH_INIT: files={len(prev)} findings={len(cands)} repo={repo.name}")
    if args.once:
        return 0

    cycles = 0
    try:
        while True:
            time.sleep(max(0.05, args.interval))
            cycles += 1
            cur = _snapshot()
            changed = sorted(rel for rel, mtime in cur.items() if prev.get(rel) != mtime)
            if changed:
                ch_cands, _ = scan_repo(repo, repo.name, changed, rules, set())
                print(f"WATCH_UPDATE: changed={len(changed)} findings={len(ch_cands)} files={','.join(changed[:5])}")
                for c in ch_cands[:10]:
                    print(f"  [{c['severity'].upper()}] {c['rule_id']} {c['file']}:{c['line_start']}")
            prev = cur
            if args.max_cycles > 0 and cycles >= args.max_cycles:
                break
    except KeyboardInterrupt:
        print("WATCH_STOPPED")
    return 0


_NESTED_QUANT_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]")
_CWE_FMT_RE = re.compile(r"^CWE-\d+$")
_VALID_SEVS = frozenset({"info", "low", "medium", "high", "critical"})
_REDOS_PROBES = ("a" * 24 + "!", " " * 24 + "!", "x" * 24 + "@")


def _cmd_validate_rules(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec validate-rules", description="Validate built-in rule packs and custom .appsec.toml rules.")
    parser.add_argument("--packs-dir", default="", help="Rule packs directory (default: shared/rule_packs).")
    parser.add_argument("--policy", default="", help="Optional .appsec.toml policy file to validate custom rules.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    shared_dir = _ensure_shared_on_path()
    packs_dir = Path(args.packs_dir).resolve() if args.packs_dir else (shared_dir / "rule_packs")
    errors: list[str] = []
    seen_ids: set[str] = set()
    rules_checked = 0

    def _check_rule(r: dict[str, object], src: str) -> None:
        nonlocal rules_checked
        rules_checked += 1
        rid = str(r.get("id") or "").strip()
        if not rid:
            errors.append(f"{src}: missing rule id")
            return
        if rid in seen_ids:
            errors.append(f"{src}: duplicate rule id '{rid}'")
        seen_ids.add(rid)
        for req_key in ("title", "category", "default_severity", "file_globs", "pattern"):
            if not r.get(req_key):
                errors.append(f"{src}:{rid}: missing required field '{req_key}'")
        sev = str(r.get("default_severity") or "").lower()
        if sev and sev not in _VALID_SEVS:
            errors.append(f"{src}:{rid}: invalid severity '{sev}'")
        cwe = str(r.get("cwe") or "").strip()
        if cwe and not _CWE_FMT_RE.match(cwe):
            errors.append(f"{src}:{rid}: invalid CWE format '{cwe}'")
        pat = str(r.get("pattern") or "")
        if pat:
            try:
                comp = re.compile(pat, re.MULTILINE)
                for probe in _REDOS_PROBES:
                    t0 = time.monotonic()
                    comp.search(probe)
                    if (time.monotonic() - t0) > 0.25:
                        errors.append(f"{src}:{rid}: slow regex probe (>0.25s, ReDoS risk)")
                        break
            except re.error as exc:
                errors.append(f"{src}:{rid}: invalid regex: {exc}")
        if _NESTED_QUANT_RE.search(pat):
            # Warn/error only on literal nested quantifiers outside character classes
            if not rid.startswith("WEB-REDOS"):
                errors.append(f"{src}:{rid}: potential nested quantifier (ReDoS risk) in pattern")
        guard = r.get("exclude_guard")
        if guard:
            try:
                re.compile(str(guard), re.MULTILINE)
            except re.error as exc:
                errors.append(f"{src}:{rid}: invalid exclude_guard regex: {exc}")

    if packs_dir.is_dir():
        for pf in sorted(packs_dir.glob("*.json")):
            try:
                data = json.loads(pf.read_text(encoding="utf-8"))
                if not isinstance(data, list):
                    errors.append(f"{pf.name}: pack must be a JSON array")
                    continue
                for r in data:
                    if isinstance(r, dict):
                        _check_rule(r, pf.name)
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"{pf.name}: invalid JSON: {exc}")
    else:
        errors.append(f"packs directory not found: {packs_dir}")

    if args.policy:
        from policy_loader import load_policy  # noqa: E402

        pp = Path(args.policy).resolve()
        try:
            pol = load_policy(pp)
            for cr in pol.get("custom_rules", []):
                _check_rule(cr, pp.name)
        except ValueError as exc:
            errors.append(f"{pp.name}: {exc}")

    report = {"schema_version": "1.0.0", "rules_checked": rules_checked, "error_count": len(errors), "errors": errors, "valid": not errors}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"VALIDATE_RULES: checked={rules_checked} errors={len(errors)} status={'PASS' if not errors else 'FAIL'}")
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
    return 0 if not errors else 2


def _cmd_fuzz_rules(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec fuzz-rules", description="Mutate golden rule fixtures to detect brittle regexes.")
    parser.add_argument("--fixtures-dir", default="", help="Path to evals/fixtures directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from scan_rules import _load_rule_packs, scan_repo  # noqa: E402

    root = Path(__file__).resolve().parent
    fix_dir = Path(args.fixtures_dir).resolve() if args.fixtures_dir else (root / "evals" / "fixtures")
    if not fix_dir.is_dir():
        print(f"ERROR: fixtures directory not found: {fix_dir}", file=sys.stderr)
        return 1

    mutations = (
        ("crlf", lambda s: s.replace("\r\n", "\n").replace("\n", "\r\n")),
        ("extra_ws", lambda s: re.sub(r"\(\s*", "(  ", s)),
        ("leading_comment", lambda s: "// appsec fuzz header\n" + s if not s.startswith("#") else "# appsec fuzz header\n" + s),
        ("trailing_spaces", lambda s: "\n".join(ln + "   " for ln in s.splitlines()) + "\n"),
    )

    brittle: list[dict[str, str]] = []
    tested = 0
    with tempfile.TemporaryDirectory(prefix="appsec-fuzz-") as tmp:
        tmp_dir = Path(tmp).resolve()
        for pack_dir in sorted(p for p in fix_dir.iterdir() if p.is_dir()):
            pack_name = pack_dir.name
            try:
                rules = _load_rule_packs(pack_name, None)
            except ValueError:
                continue
            for rule_dir in sorted(p for p in pack_dir.iterdir() if p.is_dir()):
                rule_id = rule_dir.name
                vuln_files = sorted(rule_dir.glob("vulnerable.*"))
                if not vuln_files:
                    continue
                vf = vuln_files[0]
                orig = vf.read_text(encoding="utf-8", errors="replace")
                if rule_id in ("AGENT-UNI-001",):
                    continue
                # Confirm original matches before mutating
                base_dir = tmp_dir / f"{rule_id}_base"
                base_dir.mkdir(parents=True, exist_ok=True)
                (base_dir / vf.name).write_text(orig, encoding="utf-8")
                base_hits, _ = scan_repo(base_dir, "fuzz", [vf.name], rules, set(), include_tests=True)
                if rule_id not in {h["rule_id"] for h in base_hits}:
                    continue
                for mname, mfn in mutations:
                    tested += 1
                    mut_dir = tmp_dir / f"{rule_id}_{mname}"
                    mut_dir.mkdir(parents=True, exist_ok=True)
                    (mut_dir / vf.name).write_text(mfn(orig), encoding="utf-8")
                    mhits, _ = scan_repo(mut_dir, "fuzz", [vf.name], rules, set(), include_tests=True)
                    if rule_id not in {h["rule_id"] for h in mhits}:
                        brittle.append({"pack": pack_name, "rule_id": rule_id, "mutation": mname, "file": vf.name})

    report = {"schema_version": "1.0.0", "mutations_tested": tested, "brittle_count": len(brittle), "brittle": brittle}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"FUZZ_RULES: mutations={tested} brittle={len(brittle)}")
        for b in brittle[:10]:
            print(f"  [BRITTLE] {b['rule_id']} mutation={b['mutation']} ({b['pack']}/{b['file']})")
    return 0


def _cmd_mcp_drift(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec mcp-drift", description="Check local/repo MCP configs against committed lockfile hashes.")
    parser.add_argument("--repo", default=".", help="Repository directory to scan for MCP configs.")
    parser.add_argument("--lockfile", default="mcp-tools.lock.json", help="Path to committed MCP lockfile.")
    parser.add_argument("--include-home", action="store_true", help="Also inspect ~/.cursor/mcp.json.")
    parser.add_argument("--write-lock", action="store_true", help="Create/update lockfile from discovered MCP configs.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    lock_p = Path(args.lockfile).resolve() if Path(args.lockfile).is_absolute() else (repo / args.lockfile).resolve()
    candidates = [repo / ".mcp.json", repo / "mcp_config.json", repo / ".cursor" / "mcp.json"]
    if args.include_home:
        candidates.append(Path.home() / ".cursor" / "mcp.json")
    found = [p for p in candidates if p.is_file()]

    cur_hashes: dict[str, str] = {}
    for p in found:
        label = p.relative_to(repo).as_posix() if p.is_relative_to(repo) else f"home:{p.name}"
        cur_hashes[label] = _sha256_file(p)

    if args.write_lock:
        lock_p.parent.mkdir(parents=True, exist_ok=True)
        lock_p.write_text(json.dumps({"schema_version": "1.0", "configs": cur_hashes}, indent=2) + "\n", encoding="utf-8")
        print(f"MCP_DRIFT_LOCKED: configs={len(cur_hashes)} out={lock_p}")
        return 0

    if not lock_p.is_file():
        print(f"ERROR: lockfile not found: {lock_p}", file=sys.stderr)
        return 1
    expected = json.loads(lock_p.read_text(encoding="utf-8")).get("configs", {})
    drifted = sorted(k for k in set(expected) & set(cur_hashes) if expected[k] != cur_hashes[k])
    added = sorted(set(cur_hashes) - set(expected))
    removed = sorted(set(expected) - set(cur_hashes))
    ok = not (drifted or added or removed)
    rep = {"schema_version": "1.0.0", "ok": ok, "drifted": drifted, "added": added, "removed": removed}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"MCP_DRIFT: status={'PASS' if ok else 'DRIFT'} drifted={len(drifted)} added={len(added)} removed={len(removed)}")
    return 0 if ok else 3


def _cmd_rule(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: appsec rule new --id RULE-001 --title '...' --severity high --cwe CWE-79 --pattern '...' --ext py --out-dir <dir>")
        return 0
    if argv[0] != "new":
        print(f"ERROR: unknown rule subcommand {argv[0]!r} (expected 'new').", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(prog="appsec rule new", description="Scaffold a rule JSON entry and paired vulnerable/patched regression fixtures.")
    parser.add_argument("--id", required=True, help="Rule ID (e.g. ORG-PY-001).")
    parser.add_argument("--title", required=True, help="Short rule title.")
    parser.add_argument("--category", default="custom-security", help="Rule category.")
    parser.add_argument("--severity", default="medium", choices=("info", "low", "medium", "high", "critical"), help="Default severity.")
    parser.add_argument("--cwe", default="CWE-20", help="CWE identifier (e.g. CWE-79).")
    parser.add_argument("--pattern", required=True, help="Regex pattern.")
    parser.add_argument("--ext", default="py", help="Fixture file extension without dot (default: py).")
    parser.add_argument("--out-dir", required=True, help="Directory to write rule JSON and fixtures.")
    args = parser.parse_args(argv[1:])

    try:
        re.compile(args.pattern)
    except re.error as exc:
        print(f"ERROR: invalid regex pattern: {exc}", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir).resolve()
    rule_dir = out_dir / args.id
    rule_dir.mkdir(parents=True, exist_ok=True)
    ext = args.ext.lstrip(".")
    rule_obj = {
        "id": args.id,
        "title": args.title,
        "category": args.category,
        "default_severity": args.severity,
        "file_globs": [f"*.{ext}"],
        "pattern": args.pattern,
        "exclude_guard": None,
        "capability_provides": [],
        "capability_requires": [],
        "triage_questions": [f"Is this {args.id} match reachable from untrusted input?"],
        "remediation_hint": f"Remediate {args.title}.",
        "cwe": args.cwe,
    }
    (rule_dir / f"{args.id}.json").write_text(json.dumps(rule_obj, indent=2) + "\n", encoding="utf-8")
    (rule_dir / f"vulnerable.{ext}").write_text(f"// TODO: add sample matching /{args.pattern}/\n" if ext in ("js", "ts", "go", "rs", "java", "c") else f"# TODO: add sample matching /{args.pattern}/\n", encoding="utf-8")
    (rule_dir / f"patched.{ext}").write_text(f"// TODO: add safe remediated sample\n" if ext in ("js", "ts", "go", "rs", "java", "c") else "# TODO: add safe remediated sample\n", encoding="utf-8")
    print(f"RULE_SCAFFOLDED: id={args.id} dir={rule_dir}")
    return 0


def _cmd_completions(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec completions", description="Generate zero-dependency shell completion scripts.")
    parser.add_argument("shell", choices=("bash", "zsh", "powershell"), help="Target shell.")
    args = parser.parse_args(argv)
    all_cmds = sorted(
        set(COMMAND_REGISTRY.keys())
        | {"list", "doctor", "init", "audit", "baseline", "attest", "sarif-diff", "watch", "validate-rules", "fuzz-rules", "mcp-drift", "rule", "completions", "lsp", "aggregate", "explain", "exit-codes"}
    )
    joined = " ".join(all_cmds)
    if args.shell == "bash":
        print(f'_appsec_completions() {{\n  local cur="${{COMP_WORDS[COMP_CWORD]}}"\n  COMPREPLY=( $(compgen -W "{joined}" -- "$cur") )\n}}\ncomplete -F _appsec_completions appsec')
    elif args.shell == "zsh":
        print(f'#compdef appsec\n_appsec() {{\n  local -a cmds\n  cmds=({joined})\n  _describe "command" cmds\n}}\n_appsec "$@"')
    else:
        ps_list = ", ".join(f"'{c}'" for c in all_cmds)
        print(f"Register-ArgumentCompleter -Native -CommandName appsec -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  @({ps_list}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n}}")
    return 0


def _cmd_explain(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec explain", description="Explain a rule ID with regex, CWE, guard, remediation, and repro snippet.")
    parser.add_argument("rule_id", help="Rule ID to inspect (e.g. WEB-CMD-001).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    shared_dir = _ensure_shared_on_path()
    packs_dir = shared_dir / "rule_packs"
    target_id = args.rule_id.strip().upper()
    root = Path(__file__).resolve().parent

    for pf in sorted(packs_dir.glob("*.json")):
        rules = json.loads(pf.read_text(encoding="utf-8"))
        for r in rules:
            if str(r.get("id", "")).upper() != target_id:
                continue
            repro = ""
            fix_dir = root / "evals" / "fixtures" / pf.stem / r["id"]
            if fix_dir.is_dir():
                vfiles = sorted(fix_dir.glob("vulnerable.*"))
                if vfiles:
                    repro = vfiles[0].read_text(encoding="utf-8", errors="replace").strip()
            info = {
                "id": r["id"],
                "pack": pf.stem,
                "title": r.get("title", ""),
                "severity": r.get("default_severity", ""),
                "cwe": r.get("cwe", ""),
                "file_globs": r.get("file_globs", []),
                "pattern": r.get("pattern", ""),
                "exclude_guard": r.get("exclude_guard"),
                "remediation_hint": r.get("remediation_hint", ""),
                "repro_snippet": repro,
            }
            if args.json:
                print(json.dumps(info, indent=2))
            else:
                print(f"{info['id']} [{info['severity'].upper()}] ({info['pack']}, {info['cwe'] or 'no-CWE'})")
                print(f"  Title:       {info['title']}")
                print(f"  Globs:       {', '.join(info['file_globs'])}")
                print(f"  Pattern:     {info['pattern']}")
                print(f"  Guard:       {info['exclude_guard'] or '<none>'}")
                print(f"  Remediation: {info['remediation_hint']}")
                if repro:
                    print("  Repro:\n    " + "\n    ".join(repro.splitlines()[:8]))
            return 0
    print(f"ERROR: rule ID not found: {args.rule_id}", file=sys.stderr)
    return 1


def _cmd_aggregate(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec aggregate", description="Merge multiple repo SARIF/posture JSONs into one org-wide leaderboard.")
    parser.add_argument("--inputs", nargs="+", required=True, help="SARIF or posture JSON paths.")
    parser.add_argument("--format", default="md", choices=("md", "csv", "json"), help="Output format (default: md).")
    parser.add_argument("--out", default="", help="Optional output file path.")
    args = parser.parse_args(argv)

    rows: list[dict[str, object]] = []
    for raw_p in args.inputs:
        p = Path(raw_p).resolve()
        if not p.is_file():
            print(f"ERROR: input not found: {p}", file=sys.stderr)
            return 1
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        repo_label = str(data.get("repo") or p.stem)
        if isinstance(data.get("runs"), list):
            errs = warns = notes = 0
            for run in data["runs"]:
                for res in run.get("results", []) or []:
                    lvl = str(res.get("level", "warning")).lower()
                    if lvl == "error":
                        errs += 1
                    elif lvl == "warning":
                        warns += 1
                    else:
                        notes += 1
            total = errs + warns + notes
            score = max(0, 100 - errs * 10 - warns * 3 - notes)
            rows.append({"repo": repo_label, "score": score, "total": total, "error": errs, "warning": warns, "note": notes})
        else:
            score = int(data.get("score") or data.get("posture_score") or 0)
            total = int(data.get("finding_count") or 0)
            rows.append({"repo": repo_label, "score": score, "total": total, "error": 0, "warning": 0, "note": 0})

    rows.sort(key=lambda r: (-int(r["score"]), int(r["total"]), str(r["repo"])))
    avg_score = round(sum(int(r["score"]) for r in rows) / len(rows), 1) if rows else 0.0
    if args.format == "json":
        rendered = json.dumps({"schema_version": "1.0.0", "repo_count": len(rows), "avg_score": avg_score, "leaderboard": rows}, indent=2) + "\n"
    elif args.format == "csv":
        lines = ["repo,score,total,error,warning,note"]
        for r in rows:
            lines.append(f"{r['repo']},{r['score']},{r['total']},{r['error']},{r['warning']},{r['note']}")
        rendered = "\n".join(lines) + "\n"
    else:
        lines = [
            f"## Org Security Leaderboard (avg score: {avg_score}/100)",
            "",
            "| Rank | Repo | Score | Total | Error | Warning | Note |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for idx, r in enumerate(rows, start=1):
            lines.append(f"| {idx} | `{r['repo']}` | {r['score']} | {r['total']} | {r['error']} | {r['warning']} | {r['note']} |")
        rendered = "\n".join(lines) + "\n"

    if args.out:
        out_p = Path(args.out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0


def _cmd_lsp(argv: list[str]) -> int:
    """Minimal zero-dependency stdio JSON-RPC 2.0 LSP server for inline squiggles and code-actions."""
    _ensure_shared_on_path()
    from scan_rules import _load_rule_packs, scan_repo  # noqa: E402
    from urllib.parse import unquote, urlparse  # noqa: E402

    rules = _load_rule_packs("auto", None)
    sev_map = {"critical": 1, "high": 1, "medium": 2, "low": 3, "info": 3}

    def _send(obj: dict[str, object]) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        sys.stdout.buffer.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        sys.stdout.buffer.flush()

    def _read_msg() -> dict[str, object] | None:
        headers: dict[str, str] = {}
        while True:
            line = sys.stdin.buffer.readline()
            if not line:
                return None
            if line in (b"\r\n", b"\n"):
                break
            if b":" in line:
                k, v = line.decode("ascii", errors="replace").split(":", 1)
                headers[k.strip().lower()] = v.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            return None
        body = sys.stdin.buffer.read(length)
        return json.loads(body.decode("utf-8"))

    def _diagnose(uri: str, text: str | None = None) -> list[dict[str, object]]:
        parsed = urlparse(uri)
        fpath = Path(unquote(parsed.path.lstrip("/") if os.name == "nt" and len(parsed.path) > 2 and parsed.path[2] == ":" else parsed.path))
        diags: list[dict[str, object]] = []
        with tempfile.TemporaryDirectory(prefix="appsec-lsp-") as td:
            tdir = Path(td)
            name = fpath.name or "buffer.py"
            content = text if text is not None else (fpath.read_text(encoding="utf-8", errors="replace") if fpath.is_file() else "")
            (tdir / name).write_text(content, encoding="utf-8")
            cands, _ = scan_repo(tdir, "lsp", [name], rules, set(), include_tests=True)
            for c in cands:
                ln = max(0, int(c["line_start"]) - 1)
                diags.append({
                    "range": {"start": {"line": ln, "character": 0}, "end": {"line": ln, "character": 120}},
                    "severity": sev_map.get(str(c["severity"]).lower(), 2),
                    "code": c["rule_id"],
                    "source": "appsec",
                    "message": f"{c['title']} — {c.get('remediation_hint', '')}",
                })
        return diags

    while True:
        msg = _read_msg()
        if msg is None:
            break
        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if method == "initialize":
            _send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "capabilities": {"textDocumentSync": 1, "codeActionProvider": True},
                    "serverInfo": {"name": APP_NAME, "version": VERSION},
                },
            })
        elif method in ("textDocument/didOpen", "textDocument/didSave"):
            td_doc = params.get("textDocument") if isinstance(params.get("textDocument"), dict) else {}
            uri = str(td_doc.get("uri") or "")
            txt = td_doc.get("text") if isinstance(td_doc.get("text"), str) else None
            if uri:
                _send({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": {"uri": uri, "diagnostics": _diagnose(uri, txt)}})
        elif method == "textDocument/codeAction":
            ctx = params.get("context") if isinstance(params.get("context"), dict) else {}
            actions = [
                {"title": f"Suppress {d.get('code')} (add appsec-ignore)", "kind": "quickfix"}
                for d in (ctx.get("diagnostics") or [])
                if isinstance(d, dict) and d.get("code")
            ]
            _send({"jsonrpc": "2.0", "id": mid, "result": actions})
        elif method == "shutdown":
            _send({"jsonrpc": "2.0", "id": mid, "result": None})
        elif method == "exit":
            break
    return 0


def _cmd_dev_audit(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec dev-audit", description="Audit .git/hooks, .envrc, .npmrc, and pip.conf for local hardening issues.")
    parser.add_argument("--repo", default=".", help="Target repository directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    findings: list[dict[str, object]] = []
    hooks_dir = repo / ".git" / "hooks"
    if hooks_dir.is_dir():
        for hf in sorted(hooks_dir.iterdir()):
            if hf.is_file() and not hf.name.endswith(".sample"):
                txt = hf.read_text(encoding="utf-8", errors="replace")
                if re.search(r"(?i)(?:curl|wget|powershell|eval\s+|base64)", txt):
                    findings.append({"rule_id": "DEV-HOOK-001", "severity": "high", "file": f".git/hooks/{hf.name}", "title": f"Suspicious auto-exec command in git hook: {hf.name}"})
    envrc = repo / ".envrc"
    if envrc.is_file():
        txt = envrc.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?i)(?:curl|wget|eval\s+|API_KEY=|SECRET=|TOKEN=)", txt):
            findings.append({"rule_id": "DEV-ENVRC-001", "severity": "high", "file": ".envrc", "title": "Potential leaked secret or remote exec in direnv .envrc"})
    npmrc = repo / ".npmrc"
    if npmrc.is_file():
        txt = npmrc.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?i)registry\s*=\s*http://", txt):
            findings.append({"rule_id": "DEV-NPMRC-001", "severity": "high", "file": ".npmrc", "title": "Insecure plaintext http:// npm registry configured in .npmrc"})
        if re.search(r"_authToken\s*=\s*[^\s$]+", txt):
            findings.append({"rule_id": "DEV-NPMRC-002", "severity": "critical", "file": ".npmrc", "title": "Hardcoded _authToken in .npmrc"})
    pipconf = repo / "pip.conf"
    if pipconf.is_file():
        txt = pipconf.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?i)(?:index-url\s*=\s*http://|trusted-host\s*=)", txt):
            findings.append({"rule_id": "DEV-PIP-001", "severity": "high", "file": "pip.conf", "title": "Insecure http:// index-url or trusted-host bypass in pip.conf"})
    rep = {"schema_version": "1.0.0", "finding_count": len(findings), "findings": findings}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"DEV_AUDIT: findings={len(findings)}")
        for f in findings:
            print(f"  [{str(f['severity']).upper()}] {f['rule_id']} {f['file']}: {f['title']}")
    return 0


def _cmd_export_vectors(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec export-vectors", description="Export deterministic rule TP/FP test vectors as portable JSON.")
    parser.add_argument("--out", required=True, help="Output JSON path.")
    args = parser.parse_args(argv)

    shared_dir = _ensure_shared_on_path()
    root = Path(__file__).resolve().parent
    packs_dir = shared_dir / "rule_packs"
    fix_root = root / "evals" / "fixtures"
    vectors: list[dict[str, object]] = []
    for pf in sorted(packs_dir.glob("*.json")):
        for r in json.loads(pf.read_text(encoding="utf-8")):
            rid = r["id"]
            fdir = fix_root / pf.stem / rid
            tp_text = ""
            fp_text = ""
            ext = ""
            if fdir.is_dir():
                vfiles = sorted(fdir.glob("vulnerable.*"))
                pfiles = sorted(fdir.glob("patched.*"))
                if vfiles:
                    tp_text = vfiles[0].read_text(encoding="utf-8", errors="replace")
                    ext = vfiles[0].name
                if pfiles:
                    fp_text = pfiles[0].read_text(encoding="utf-8", errors="replace")
            vectors.append({
                "id": rid,
                "pack": pf.stem,
                "cwe": r.get("cwe", ""),
                "severity": r.get("default_severity", ""),
                "pattern": r.get("pattern", ""),
                "exclude_guard": r.get("exclude_guard"),
                "filename": ext,
                "vulnerable": tp_text,
                "patched": fp_text,
            })
    payload = {"schema_version": "1.0.0", "vector_count": len(vectors), "vectors": vectors}
    out_p = Path(args.out).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"EXPORTED_VECTORS: count={len(vectors)} out={out_p}")
    return 0


def _cmd_serve(argv: list[str]) -> int:
    from http.server import BaseHTTPRequestHandler, HTTPServer

    parser = argparse.ArgumentParser(prog="appsec serve", description="Loopback-only (127.0.0.1) interactive HTML review viewer.")
    parser.add_argument("--local", action="store_true", help="Bind strictly to 127.0.0.1 (enforced always).")
    parser.add_argument("--repo", default=".", help="Repository directory to scan when --report is omitted.")
    parser.add_argument("--report", default="", help="Optional pre-generated HTML or findings JSON report.")
    parser.add_argument("--port", type=int, default=8765, help="Local port (default: 8765).")
    parser.add_argument("--once", action="store_true", help="Build viewer HTML, verify loopback bind, and exit.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from export_sarif import build_html_report, to_schema_findings  # noqa: E402
    from scan_rules import _collect_files, _load_rule_packs, _to_findings, scan_repo  # noqa: E402

    if args.report and Path(args.report).is_file():
        rp = Path(args.report)
        if rp.suffix.lower() == ".html":
            html_bytes = rp.read_bytes()
        else:
            raw = json.loads(rp.read_text(encoding="utf-8"))
            recs = raw.get("findings", raw.get("candidates", raw)) if isinstance(raw, dict) else raw
            html_bytes = build_html_report(to_schema_findings(recs if isinstance(recs, list) else [], rp.stem)).encode("utf-8")
    else:
        repo = Path(args.repo).resolve()
        cands, _ = scan_repo(repo, repo.name, _collect_files(repo, None), _load_rule_packs("auto", None), set())
        html_bytes = build_html_report(_to_findings(cands, repo.name), repo_name=repo.name).encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(html_bytes)

        def log_message(self, format: str, *a: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", args.port), _Handler)
    actual_port = server.server_address[1]
    print(f"SERVE_LOCAL: url=http://127.0.0.1:{actual_port}/ bytes={len(html_bytes)}")
    if args.once:
        server.server_close()
        return 0
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _cmd_hotspots(argv: list[str]) -> int:
    import subprocess as _sp

    parser = argparse.ArgumentParser(prog="appsec hotspots", description="Rank top-5 riskiest files by git code churn x finding count.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--top", type=int, default=5, help="Number of hotspot files to return (default: 5).")
    parser.add_argument("--max-commits", type=int, default=100, help="Commits inspected for churn (default: 100).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    churn: dict[str, int] = {}
    if (repo / ".git").exists():
        proc = _sp.run(
            ["git", "log", f"-n{max(1, args.max_commits)}", "--name-only", "--pretty=format:"],
            cwd=repo,
            shell=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            for ln in proc.stdout.splitlines():
                p = ln.strip().replace("\\", "/")
                if p:
                    churn[p] = churn.get(p, 0) + 1

    cands, _ = scan_repo(repo, repo.name, _collect_files(repo, None), _load_rule_packs("auto", None), set())
    finding_counts: dict[str, int] = {}
    for c in cands:
        fp = str(c["file"]).replace("\\", "/")
        finding_counts[fp] = finding_counts.get(fp, 0) + 1

    rows = []
    for fp, fcnt in finding_counts.items():
        ch = max(1, churn.get(fp, 0))
        rows.append({"file": fp, "findings": fcnt, "churn_commits": churn.get(fp, 0), "hotspot_score": fcnt * ch})
    rows.sort(key=lambda r: (-int(r["hotspot_score"]), -int(r["findings"]), str(r["file"])))
    top_rows = rows[: max(1, args.top)]
    if args.json:
        print(json.dumps({"schema_version": "1.0.0", "hotspots": top_rows}, indent=2))
    else:
        print(f"HOTSPOTS: top={len(top_rows)} repo={repo.name}")
        for r in top_rows:
            print(f"  score={r['hotspot_score']:>4}  findings={r['findings']:>2}  churn={r['churn_commits']:>3}  {r['file']}")
    return 0


def _cmd_check_csp(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec check-csp", description="Offline Content-Security-Policy evaluator.")
    parser.add_argument("--policy", default="", help="Raw CSP header value string.")
    parser.add_argument("--file", default="", help="HTML/config file to extract CSP from.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    policies: list[str] = []
    if args.policy:
        policies.append(args.policy.strip())
    elif args.file:
        fp = Path(args.file).resolve()
        if not fp.is_file():
            print(f"ERROR: file not found: {fp}", file=sys.stderr)
            return 1
        txt = fp.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'(?i)(?:content-security-policy["\']?\s*[:=]\s*["\']([^"\']+)["\']|http-equiv=["\']Content-Security-Policy["\'][^>]*content=["\']([^"\']+)["\'])', txt):
            policies.append((m.group(1) or m.group(2) or "").strip())
    else:
        print("ERROR: supply --policy '...' or --file <path>.", file=sys.stderr)
        return 1

    issues: list[dict[str, str]] = []
    for csp in policies:
        dirs: dict[str, str] = {}
        for part in csp.split(";"):
            toks = part.strip().split()
            if toks:
                dirs[toks[0].lower()] = " ".join(toks[1:]).lower()
        for dname, val in dirs.items():
            if "'unsafe-inline'" in val:
                issues.append({"rule_id": "CSP-UNSAFE-INLINE-001", "severity": "high", "directive": dname, "detail": f"Directive '{dname}' allows 'unsafe-inline'"})
            if "'unsafe-eval'" in val:
                issues.append({"rule_id": "CSP-UNSAFE-EVAL-001", "severity": "high", "directive": dname, "detail": f"Directive '{dname}' allows 'unsafe-eval'"})
        if "default-src" not in dirs or "*" in dirs.get("default-src", "").split():
            issues.append({"rule_id": "CSP-DEFAULT-WILDCARD-001", "severity": "high", "directive": "default-src", "detail": "Missing or wildcard '*' default-src"})
        if "frame-ancestors" not in dirs:
            issues.append({"rule_id": "CSP-FRAME-ANCESTORS-001", "severity": "medium", "directive": "frame-ancestors", "detail": "Missing frame-ancestors clickjacking protection"})
        if dirs.get("object-src", "") != "'none'":
            issues.append({"rule_id": "CSP-OBJECT-SRC-001", "severity": "low", "directive": "object-src", "detail": "Recommended object-src 'none'"})

    rep = {"schema_version": "1.0.0", "policies_checked": len(policies), "issue_count": len(issues), "issues": issues}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"CHECK_CSP: policies={len(policies)} issues={len(issues)}")
        for i in issues:
            print(f"  [{i['severity'].upper()}] {i['rule_id']} ({i['directive']}): {i['detail']}")
    return 2 if any(i["severity"] == "high" for i in issues) else 0


def _cmd_diff_risk(argv: list[str]) -> int:
    import subprocess as _sp

    parser = argparse.ArgumentParser(prog="appsec diff-risk", description="Score a git diff by security blast radius instead of raw line count.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--ref", default="HEAD~1", help="Git ref to diff against (default: HEAD~1).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    proc = _sp.run(["git", "diff", args.ref, "--no-color", "-U0"], cwd=repo, shell=False, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False)
    if proc.returncode != 0:
        print(f"ERROR: git diff failed: {proc.stderr.strip()}", file=sys.stderr)
        return 1
    score = 0
    reasons: list[str] = []
    cur_file = ""
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            low = cur_file.lower()
            if any(k in low for k in ("auth", "login", "jwt", "session", "oauth")):
                score += 25
                reasons.append(f"auth-surface:{cur_file}")
            elif any(k in low for k in ("crypto", "tls", "cert", "secret")):
                score += 25
                reasons.append(f"crypto-surface:{cur_file}")
            elif ".github/workflows/" in low:
                score += 20
                reasons.append(f"ci-workflow:{cur_file}")
        elif line.startswith("-") and not line.startswith("---"):
            if re.search(r"\b(?:require_auth|verify_signature|hmac\.compare_digest|is_relative_to|secure_filename|csrf)\b", line):
                score += 30
                reasons.append(f"removed-guard:{cur_file}")
        elif line.startswith("+") and not line.startswith("+++"):
            if re.search(r"\b(?:pickle\.loads|yaml\.load|eval\(|exec\(|shell=True)\b", line):
                score += 25
                reasons.append(f"added-dangerous-sink:{cur_file}")
    score = min(100, score)
    level = "critical" if score >= 75 else ("high" if score >= 50 else ("medium" if score >= 25 else "low"))
    rep = {"schema_version": "1.0.0", "ref": args.ref, "risk_score": score, "risk_level": level, "signals": sorted(set(reasons))}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"DIFF_RISK: score={score}/100 level={level} signals={len(rep['signals'])}")
    return 0


def _cmd_stego_scan(argv: list[str]) -> int:
    import base64
    from collections import Counter
    import math

    parser = argparse.ArgumentParser(prog="appsec stego-scan", description="Detect suspicious high-entropy encoded blobs in non-secret assets.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    blob_re = re.compile(r"[A-Za-z0-9+/=]{64,}")
    hits: list[dict[str, object]] = []
    exts = {".md", ".svg", ".txt", ".rst"}

    def _ent(s: str) -> float:
        c = Counter(s)
        n = len(s)
        return -sum((v / n) * math.log2(v / n) for v in c.values()) if n else 0.0

    for dp, dns, fns in os.walk(repo, followlinks=False):
        dns[:] = sorted(d for d in dns if d not in {".git", "node_modules", "__pycache__", ".appsec-cache"})
        for fn in sorted(fns):
            full = Path(dp) / fn
            ext = full.suffix.lower()
            rel = full.relative_to(repo).as_posix()
            if ext in exts:
                txt = full.read_text(encoding="utf-8", errors="replace")
                for m in blob_re.finditer(txt):
                    s = m.group(0)
                    h = _ent(s)
                    if h >= 4.8:
                        hits.append({"rule_id": "FOR-STEGO-001", "file": rel, "entropy": round(h, 2), "length": len(s), "title": f"High-entropy blob ({len(s)} chars, H={h:.2f}) in non-secret asset"})
            elif ext == ".png":
                raw = full.read_bytes()
                marker = raw.find(b"IEND")
                if marker != -1 and len(raw) - (marker + 8) > 32:
                    hits.append({"rule_id": "FOR-STEGO-002", "file": rel, "trailing_bytes": len(raw) - (marker + 8), "title": "Unexpected trailing payload bytes after PNG IEND chunk"})
    rep = {"schema_version": "1.0.0", "finding_count": len(hits), "findings": hits}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"STEGO_SCAN: findings={len(hits)}")
    return 0


def _cmd_heatmap(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec heatmap", description="Emit Mermaid trust-boundary crossing heatmap.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--out", default="", help="Optional output .mmd/.md file.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    cands, _ = scan_repo(repo, repo.name, _collect_files(repo, None), _load_rule_packs("auto", None), set())
    domains = {"sql": "DB", "path": "FS", "cmd": "Shell", "command": "Shell", "crypto": "Crypto", "tls": "Network", "ssrf": "Network", "llm": "LLM", "prompt": "LLM", "rag": "LLM", "agent": "LLM"}
    edges: dict[str, int] = {}
    for c in cands:
        cat = str(c.get("category", "")).lower()
        target = "App"
        for k, dom in domains.items():
            if k in cat:
                target = dom
                break
        edges[target] = edges.get(target, 0) + 1
    lines = ["flowchart LR", "  Untrusted[\"Untrusted Input\"]"]
    for dom, cnt in sorted(edges.items()):
        lines.append(f"  Untrusted -->|\"{cnt} crossing(s)\"| {dom}[\"{dom}\"]")
    if not edges:
        lines.append("  Untrusted -->|\"0 crossings\"| Clean[\"Clean\"]")
    rendered = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).resolve().write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0


def _cmd_learn_fp(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec learn-fp", description="Suggest safe rule-narrowing guard diffs from resolved baselines.")
    parser.add_argument("--baseline", required=True, help="Path to baseline JSON file.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    bp = Path(args.baseline).resolve()
    if not bp.is_file():
        print(f"ERROR: baseline not found: {bp}", file=sys.stderr)
        return 1
    entries = json.loads(bp.read_text(encoding="utf-8")).get("entries", [])
    by_rule: dict[str, list[str]] = {}
    for e in entries:
        if isinstance(e, dict) and e.get("rule_id"):
            by_rule.setdefault(str(e["rule_id"]), []).append(str(e.get("file", "")))
    suggestions = [
        {"rule_id": rid, "suppressed_count": len(files), "suggested_action": f"Review exclude_globs or add context guard for {rid}", "sample_files": sorted(set(files))[:5]}
        for rid, files in sorted(by_rule.items(), key=lambda x: -len(x[1]))
    ]
    rep = {"schema_version": "1.0.0", "suggestion_count": len(suggestions), "suggestions": suggestions}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"LEARN_FP: suggestions={len(suggestions)}")
        for s in suggestions[:10]:
            print(f"  {s['rule_id']} (n={s['suppressed_count']}): {s['suggested_action']}")
    return 0


def _cmd_mutate_rules(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec mutate-rules", description="Score rule evasion resistance using synthetic wrapper/split mutations.")
    parser.add_argument("--fixtures-dir", default="", help="Fixtures directory (default: evals/fixtures).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from scan_rules import _load_rule_packs, scan_repo  # noqa: E402

    fix_dir = Path(args.fixtures_dir).resolve() if args.fixtures_dir else (Path(__file__).resolve().parent / "evals" / "fixtures")
    muts = (
        ("tab_indent", lambda s: "\t" + s.replace("\n", "\n\t")),
        ("padded_parens", lambda s: s.replace("(", "( ")),
        ("blank_lines", lambda s: "\n" + s + "\n"),
    )
    caught = total = 0
    weak: list[dict[str, str]] = []
    with tempfile.TemporaryDirectory(prefix="appsec-mut-") as td:
        troot = Path(td).resolve()
        for pdir in sorted(p for p in fix_dir.iterdir() if p.is_dir()):
            try:
                rules = _load_rule_packs(pdir.name, None)
            except ValueError:
                continue
            for rdir in sorted(p for p in pdir.iterdir() if p.is_dir()):
                vfiles = sorted(rdir.glob("vulnerable.*"))
                if not vfiles or rdir.name == "AGENT-UNI-001":
                    continue
                vf = vfiles[0]
                orig = vf.read_text(encoding="utf-8", errors="replace")
                for mname, mfn in muts:
                    total += 1
                    mdir = troot / f"{rdir.name}_{mname}"
                    mdir.mkdir(parents=True, exist_ok=True)
                    (mdir / vf.name).write_text(mfn(orig), encoding="utf-8")
                    hits, _ = scan_repo(mdir, "mut", [vf.name], rules, set(), include_tests=True)
                    if rdir.name in {h["rule_id"] for h in hits}:
                        caught += 1
                    else:
                        weak.append({"rule_id": rdir.name, "mutation": mname})
    res_rate = round((caught / total) * 100.0, 2) if total else 100.0
    rep = {"schema_version": "1.0.0", "mutations": total, "caught": caught, "evasion_resistance_pct": res_rate, "weak": weak}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"MUTATE_RULES: mutations={total} caught={caught} resistance={res_rate}%")
    return 0


def _cmd_consensus(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec consensus", description="Merge engine outputs and boost confidence when independent engines agree.")
    parser.add_argument("--inputs", nargs="+", required=True, help="Finding JSON files from multiple engines.")
    parser.add_argument("--out", default="", help="Optional output JSON path.")
    args = parser.parse_args(argv)

    buckets: dict[tuple[str, int], dict[str, object]] = {}
    for raw_p in args.inputs:
        data = json.loads(Path(raw_p).resolve().read_text(encoding="utf-8-sig"))
        src = Path(raw_p).stem
        items = data.get("findings", data.get("candidates", data)) if isinstance(data, dict) else data
        for it in items if isinstance(items, list) else []:
            if not isinstance(it, dict):
                continue
            tgt = it.get("target") if isinstance(it.get("target"), dict) else {}
            fp = str(tgt.get("file") or it.get("file") or "").replace("\\", "/")
            ln = int(tgt.get("line_start") or it.get("sink_line") or it.get("line") or 0)
            key = (fp, ln)
            b = buckets.setdefault(key, {"file": fp, "line": ln, "engines": set(), "rule_ids": set(), "severity": str(it.get("severity", "medium"))})
            b["engines"].add(str(it.get("skill_source") or src))
            b["rule_ids"].add(str(it.get("rule_id") or it.get("id") or ""))
    out_items = []
    boosted = 0
    for b in sorted(buckets.values(), key=lambda x: (str(x["file"]), int(x["line"]))):
        ecnt = len(b["engines"])
        conf = "high" if ecnt >= 2 else "medium"
        if ecnt >= 2:
            boosted += 1
        out_items.append({"file": b["file"], "line": b["line"], "engine_count": ecnt, "engines": sorted(b["engines"]), "rule_ids": sorted(b["rule_ids"]), "severity": b["severity"], "confidence": conf})
    rep = {"schema_version": "1.0.0", "total": len(out_items), "consensus_boosted": boosted, "findings": out_items}
    if args.out:
        Path(args.out).resolve().write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0


def _cmd_dna(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec dna", description="Emit deterministic zero-config repo security-DNA fingerprint.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--out", default="", help="Optional output JSON path.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    files = _collect_files(repo, None)
    langs: set[str] = set()
    ai_exposed = False
    for f in files:
        fl = f.lower()
        if fl.endswith(".py"):
            langs.add("python")
        elif fl.endswith((".js", ".ts", ".jsx", ".tsx")):
            langs.add("js_ts")
        elif fl.endswith(".go"):
            langs.add("go")
        elif fl.endswith(".rs"):
            langs.add("rust")
        elif fl.endswith(".java"):
            langs.add("java")
        if fl.endswith(("mcp.json", ".mcp.json", "mcp_config.json", "agents.md", "claude.md", ".cursorrules")):
            ai_exposed = True
    cands, _ = scan_repo(repo, repo.name, files, _load_rule_packs("auto", None), set())
    sev_counts: dict[str, int] = {}
    for c in cands:
        sv = str(c.get("severity", "low"))
        sev_counts[sv] = sev_counts.get(sv, 0) + 1
    dna_basis = json.dumps({"langs": sorted(langs), "files": len(files), "ai": ai_exposed, "sevs": sev_counts}, sort_keys=True)
    rep = {
        "schema_version": "1.0.0",
        "repo": repo.name,
        "dna_sha256": hashlib.sha256(dna_basis.encode("utf-8")).hexdigest()[:16],
        "languages": sorted(langs),
        "file_count": len(files),
        "ai_mcp_surface": ai_exposed,
        "finding_count": len(cands),
        "by_severity": sev_counts,
    }
    if args.out:
        Path(args.out).resolve().write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0


def _cmd_clone_scan(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec clone-scan", description="Hash normalized AST function shapes for vendored-clone matching.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from check_deps import hash_ast_shapes  # noqa: E402

    shapes = hash_ast_shapes(Path(args.repo).resolve())
    by_hash: dict[str, list[dict[str, object]]] = {}
    for s in shapes:
        by_hash.setdefault(s["shape_hash"], []).append(s)
    clones = {h: items for h, items in by_hash.items() if len(items) >= 2}
    rep = {"schema_version": "1.0.0", "functions_hashed": len(shapes), "clone_groups": len(clones), "clones": clones}
    print(json.dumps(rep, indent=2))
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

    if cmd == "list":
        return _cmd_list(rest)

    if cmd == "doctor":
        return _cmd_doctor(rest)

    if cmd == "init":
        return _cmd_init(rest)

    if cmd == "audit":
        return _cmd_audit(rest)

    if cmd == "baseline":
        return _cmd_baseline(rest)

    if cmd == "attest":
        return _cmd_attest(rest)

    if cmd == "sarif-diff":
        return _cmd_sarif_diff(rest)

    if cmd == "watch":
        return _cmd_watch(rest)

    if cmd == "validate-rules":
        return _cmd_validate_rules(rest)

    if cmd == "fuzz-rules":
        return _cmd_fuzz_rules(rest)

    if cmd == "mcp-drift":
        return _cmd_mcp_drift(rest)

    if cmd == "rule":
        return _cmd_rule(rest)

    if cmd == "completions":
        return _cmd_completions(rest)

    if cmd == "explain":
        return _cmd_explain(rest)

    if cmd == "aggregate":
        return _cmd_aggregate(rest)

    if cmd == "lsp":
        return _cmd_lsp(rest)

    if cmd == "dev-audit":
        return _cmd_dev_audit(rest)

    if cmd == "export-vectors":
        return _cmd_export_vectors(rest)

    if cmd == "serve":
        return _cmd_serve(rest)

    if cmd == "hotspots":
        return _cmd_hotspots(rest)

    if cmd == "check-csp":
        return _cmd_check_csp(rest)

    if cmd == "diff-risk":
        return _cmd_diff_risk(rest)

    if cmd == "stego-scan":
        return _cmd_stego_scan(rest)

    if cmd == "heatmap":
        return _cmd_heatmap(rest)

    if cmd == "learn-fp":
        return _cmd_learn_fp(rest)

    if cmd == "mutate-rules":
        return _cmd_mutate_rules(rest)

    if cmd == "consensus":
        return _cmd_consensus(rest)

    if cmd == "dna":
        return _cmd_dna(rest)

    if cmd == "clone-scan":
        return _cmd_clone_scan(rest)

    if cmd == "exit-codes":
        return _cmd_exit_codes(rest)

    if cmd == "mcp":
        return _dispatch_module("mcp-audit", rest)

    if cmd in COMMAND_REGISTRY:
        return _dispatch_module(cmd, rest)

    print(f"ERROR: unknown subcommand '{cmd}'. Run 'appsec --help' for usage.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

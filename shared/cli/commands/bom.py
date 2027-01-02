"""Environment diagnostics, MCP config generation, CI templates, and tailored policy init."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ..common import (
    APP_NAME,
    COMMAND_REGISTRY,
    VERSION,
    _detect_install_mode,
    _resolve_shared_dir,
)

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
        cmd, args = "uvx", ["--from", APP_NAME, "appsec-mcp"]
    elif launcher == "pipx":
        cmd, args = "pipx", ["run", "--spec", APP_NAME, "appsec-mcp"]
    else:
        cmd, args = "appsec-mcp", []
    return {
        "mcpServers": {
            APP_NAME: {
                "command": cmd,
                "args": args,
                "env": {"PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1"},
            }
        }
    }


def _generate_tailored_policy(repo: Path) -> str:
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
    cand_names = {c[0] for c in candidate_excludes}
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        rel_dir = Path(dirpath).relative_to(repo).as_posix()
        for d in dirnames:
            if rel_dir == "." and d.lower() in cand_names:
                found_dirs.add(d.lower())
        dirnames[:] = [
            d for d in dirnames if d.lower() not in skip_walk and d.lower() not in {"node_modules", ".venv", "venv", "target", "dist", "build"}
        ]
        for fname in filenames:
            ext = Path(fname).suffix.lower()
            if ext:
                ext_counts[ext] = ext_counts.get(ext, 0) + 1

    excludes = [glob for name, glob in candidate_excludes if name in found_dirs] or ["vendor/**", "dist/**", "build/**"]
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

    excl_str = ", ".join(f'"{e}"' for e in excludes)
    lines = [
        f"# Auto-generated by appsec init --target policy (detected: {', '.join(langs) if langs else 'general'})",
        "[scan]",
        f"exclude_paths = [{excl_str}]",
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
            "", "# [[custom_rules]]", '# id = "ORG-PY-EVAL-001"', '# title = "Disallow dynamic eval()"',
            '# severity = "high"', '# regex = "\\\\beval\\\\s*\\\\("', '# globs = ["*.py"]',
            '# remediation = "Use ast.literal_eval() or explicit parsing."',
        ])
    elif "js_ts" in langs:
        lines.extend([
            "", "# [[custom_rules]]", '# id = "ORG-JS-DOCWRITE-001"', '# title = "Disallow document.write()"',
            '# severity = "medium"', '# regex = "\\\\bdocument\\\\.write\\\\s*\\\\("',
            '# globs = ["*.js", "*.ts", "*.jsx", "*.tsx"]', '# remediation = "Use textContent or safe DOM APIs."',
        ])
    return "\n".join(lines) + "\n"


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
    parser.add_argument("--use", default="uvx", choices=("uvx", "pipx", "appsec-mcp"), help="MCP launcher binary (default: uvx).")
    parser.add_argument("--out", default=".", help="Directory where files are written when --write is set (default: .).")
    parser.add_argument("--repo", default=".", help="Target repository directory inspected for --target policy (default: .).")
    parser.add_argument("--write", action="store_true", help="Write generated starter files under --out instead of only printing.")
    parser.add_argument("--json", action="store_true", help="Print generated artifact metadata and content as JSON.")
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
                {"name": APP_NAME, "version": VERSION, "launcher": args.use, "wrote_files": bool(args.write), "artifacts": emitted},
                indent=2,
            )
        )
        return 0

    for item in emitted:
        print(f"# [{'WROTE' if args.write else 'TEMPLATE'}] {item['target']} -> {item['path']}")
        print(item["content"].rstrip())
    return 0

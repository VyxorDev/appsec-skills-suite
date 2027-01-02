#!/usr/bin/env python3
"""Universal target profiler producing a deterministic audit-plan.json."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "0.2.0"

DEFAULT_EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor"}
)

FRAMEWORK_MARKERS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("fastapi", "python-web", re.compile(r"\bfastapi\b|from\s+fastapi\s+import", re.IGNORECASE)),
    ("flask", "python-web", re.compile(r"\bflask\b|from\s+flask\s+import", re.IGNORECASE)),
    ("django", "python-web", re.compile(r"\bdjango\b|from\s+django\b", re.IGNORECASE)),
    ("express", "js-ts-web", re.compile(r"""["']express["']|\bfrom\s+["']express["']""")),
    ("nestjs", "js-ts-web", re.compile(r"""@nestjs/""")),
    ("nextjs", "js-ts-web", re.compile(r"""["']next["']|next\.config\.""")),
    ("react", "js-ts-web", re.compile(r"""["']react["']|dangerouslySetInnerHTML""")),
    ("click", "cli-parser", re.compile(r"\bimport\s+click\b|\bclick\.command\b")),
    ("typer", "cli-parser", re.compile(r"\bimport\s+typer\b|\btyper\.Typer\b")),
    ("argparse", "cli-parser", re.compile(r"\bargparse\.ArgumentParser\b")),
    ("clap", "cli-parser", re.compile(r"\bclap\b")),
    ("cobra", "cli-parser", re.compile(r"spf13/cobra")),
    ("openapi", "api-spec", re.compile(r"""["']?openapi["']?\s*[:=]|["']?swagger["']?\s*[:=]""", re.IGNORECASE)),
    ("graphql", "api-spec", re.compile(r"\btype\s+Query\b|\btype\s+Mutation\b")),
    ("ai-agent-sdk", "agentic-code", re.compile(r"\b(?:import\s+openai|from\s+openai\b|import\s+anthropic|from\s+anthropic\b|from\s+langchain|import\s+langchain|from\s+langgraph|import\s+crewai|from\s+google\s+import\s+genai|@modelcontextprotocol/)\b")),
)


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(4096)
    except OSError:
        return True


def _collect_files(repo: Path, scope_path: str | None) -> list[str]:
    if scope_path:
        scope_file = Path(scope_path).resolve()
        data = json.loads(scope_file.read_text(encoding="utf-8"))
        in_scope = data.get("in_scope")
        if isinstance(in_scope, list):
            return sorted(str(p).replace("\\", "/").lstrip("./") for p in in_scope)
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in DEFAULT_EXCLUDED_DIRS)
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if not full.is_symlink():
                files.append(full.relative_to(repo).as_posix())
    return sorted(files)


def _entry_category(rel: str, sample: str) -> str | None:
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    if low.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
        return "ci_workflow"
    if name == "dockerfile" or name.startswith("dockerfile.") or "docker-compose" in name or name == "compose.yml":
        return "container_config"
    if name.endswith(".tf") or (name.endswith((".yml", ".yaml")) and "apiVersion:" in sample and "kind:" in sample):
        return "iac_manifest"
    if name.endswith((".yaml", ".yml", ".json")) and ("openapi" in name or "swagger" in name or re.search(r'"openapi"\s*:', sample) or re.search(r"^openapi\s*:", sample, re.MULTILINE)):
        return "openapi_spec"
    if name.endswith(".graphql") or name.endswith(".gql"):
        return "graphql_schema"
    if any(tok in low for tok in ("route", "router", "views.py", "urls.py", "handler", "controller", "api/")):
        return "http_route"
    if any(tok in low for tok in ("cli", "main.py", "__main__.py", "cmd/")):
        return "cli_entry"
    if any(tok in low for tok in ("parser", "decode", "ingest", "import", "export", "upload", "loader")):
        return "parser_or_io"
    return None


def _select_rule_packs(archetypes: set[str]) -> list[str]:
    packs: list[str] = []
    if archetypes & {"python-web", "api-spec", "js-ts-web"}:
        packs.append("web_api")
    if "js-ts-web" in archetypes:
        packs.append("js_ts_frontend")
    if archetypes & {"cli-parser", "systems-native"}:
        packs.append("cli_parsers")
    if "systems-native" in archetypes:
        packs.append("systems_go_rust")
    if "c-ffi" in archetypes:
        packs.append("c_ffi_memory")
    if "cicd-iac" in archetypes:
        packs.append("cicd_iac")
    if "agent-supply-chain" in archetypes:
        packs.append("agent_supply_chain")
    if "agentic-code" in archetypes:
        packs.append("agentic_code")
    if not packs:
        packs.extend(["web_api", "cli_parsers"])
    return sorted(dict.fromkeys(packs))


def _ordered_commands(
    repo: str,
    out_dir: str,
    packs: list[str],
    entry_points: list[dict[str, str]],
    url: str | None,
) -> list[dict[str, str]]:
    packs_csv = ",".join(packs)
    cmds: list[dict[str, str]] = [
        {
            "stage": "scan",
            "command": (
                f"python shared/scan_rules.py --repo {repo} --packs {packs_csv} "
                f"--scope {out_dir}/scope.json --known {out_dir}/known-findings.json "
                f"--out {out_dir}/candidates.json --emit-cards {out_dir}/triage-cards.json"
            ),
        },
        {
            "stage": "triage_init",
            "command": (
                f"python shared/triage_queue.py init --cards {out_dir}/triage-cards.json --state-dir {out_dir}"
            ),
        },
        {
            "stage": "triage_next",
            "command": f"python shared/triage_queue.py next --state-dir {out_dir}",
        },
    ]

    api_specs = [e["path"] for e in entry_points if e["category"] == "openapi_spec"]
    if api_specs:
        cmds.append(
            {
                "stage": "surface_probe_openapi",
                "command": (
                    f"python skills/surface-probe/scripts/probe_surface.py audit-openapi "
                    f"--spec {repo}/{api_specs[0]} --out {out_dir}/api-audit.json "
                    f"--emit-findings {out_dir}/leads-api.json"
                ),
            }
        )
    if url:
        cmds.append(
            {
                "stage": "surface_probe_http",
                "command": (
                    f"python skills/surface-probe/scripts/probe_surface.py probe-http "
                    f"--url {url} --out {out_dir}/probe.json --emit-findings {out_dir}/leads-http.json"
                ),
            }
        )

    cmds.extend(
        [
            {
                "stage": "triage_export",
                "command": (
                    f"python shared/triage_queue.py export --state-dir {out_dir} "
                    f"--out-findings {out_dir}/findings-triaged.json "
                    f"--out-primitives {out_dir}/primitives.json "
                    f"--out-escalations {out_dir}/escalations.json"
                ),
            },
            {
                "stage": "chain",
                "command": (
                    f"python skills/chain-weaver/scripts/chain_graph.py --input {out_dir}/primitives.json "
                    f"--output {out_dir}/chains.json --emit-findings {out_dir}/chain-findings.json --strict-and"
                ),
            },
            {
                "stage": "scrub",
                "command": (
                    f"python skills/repro-forge/scripts/scrub.py --json {out_dir}/findings-triaged.json "
                    f"--output {out_dir}/findings-scrubbed.json"
                ),
            },
            {
                "stage": "sarif",
                "command": (
                    f"python shared/export_sarif.py --input {out_dir}/findings-scrubbed.json "
                    f"--output {out_dir}/report.sarif"
                ),
            },
        ]
    )
    return cmds


AGENT_MARKER_FILES = frozenset(
    {"skill.md", "agents.md", "claude.md", ".cursorrules", "mcp.json", ".mcp.json"}
)


def _is_agent_supply_chain_marker(rel: str) -> bool:
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    if name in AGENT_MARKER_FILES:
        return True
    if low.startswith("skills/") or "/skills/" in low:
        return True
    if low.startswith(".github/workflows/"):
        return True
    return False


def profile_target(repo: Path, scope_path: str | None, url: str | None, out_dir_label: str) -> dict[str, Any]:
    rel_files = _collect_files(repo, scope_path)
    # Exclude evals/fixtures/ from self-triggering unless explicitly targeted
    repo_posix = repo.as_posix().lower()
    if "evals/fixtures" not in repo_posix:
        rel_files = [r for r in rel_files if not r.lower().startswith("evals/fixtures/")]
    archetypes: set[str] = set()
    frameworks: set[str] = set()
    entry_points: list[dict[str, str]] = []

    for rel in rel_files:
        low = rel.lower()
        suffix = Path(rel).suffix.lower()
        if suffix in {".c", ".h", ".cpp", ".cc", ".hpp", ".rs", ".go"}:
            archetypes.add("systems-native")
        if suffix in {".c", ".h", ".cpp", ".cc", ".hpp"}:
            archetypes.add("c-ffi")
        if low.startswith(".github/workflows/") or low.endswith(".tf") or "dockerfile" in low or "docker-compose" in low:
            archetypes.add("cicd-iac")
        if _is_agent_supply_chain_marker(rel):
            archetypes.add("agent-supply-chain")
        if suffix in {".graphql", ".gql"}:
            archetypes.add("api-spec")
            frameworks.add("graphql")

        full = (repo / rel).resolve()
        sample = ""
        if full.is_file() and not _is_binary(full) and full.stat().st_size <= 512_000:
            try:
                sample = full.read_text(encoding="utf-8", errors="replace")[:32_768]
            except OSError:
                sample = ""

        for fw_name, arch, pat in FRAMEWORK_MARKERS:
            if pat.search(sample):
                frameworks.add(fw_name)
                archetypes.add(arch)

        ecat = _entry_category(rel, sample)
        if ecat is not None:
            entry_points.append({"path": rel, "category": ecat})
            if ecat == "openapi_spec":
                archetypes.add("api-spec")
            elif ecat in {"ci_workflow", "container_config", "iac_manifest"}:
                archetypes.add("cicd-iac")
            elif ecat == "cli_entry" and suffix in {".py", ".go", ".rs"}:
                archetypes.add("cli-parser")

    if not archetypes:
        archetypes.add("generic")

    packs = _select_rule_packs(archetypes)
    sorted_arch = sorted(archetypes)
    sorted_fw = sorted(frameworks)
    entry_points.sort(key=lambda item: (item["category"], item["path"]))

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "scanned_files": len(rel_files),
        "archetypes": sorted_arch,
        "frameworks": sorted_fw,
        "entry_points": entry_points,
        "selected_rule_packs": packs,
        "target_url": url,
        "ordered_commands": _ordered_commands(repo.name, out_dir_label, packs, entry_points, url),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Profile a target repository and emit a deterministic audit-plan.json."
    )
    parser.add_argument("--repo", required=True, help="Path to target repository or worktree.")
    parser.add_argument("--scope", help="Optional scope.json from audit-worktree.")
    parser.add_argument("--url", help="Optional web/API URL for surface-probe commands.")
    parser.add_argument("--out", required=True, help="Output path for audit-plan.json.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    out_path = Path(args.out).resolve()
    out_dir_label = out_path.parent.name or "audit_dir"

    try:
        plan = profile_target(repo, args.scope, args.url, out_dir_label)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    print(
        f"PROFILED: archetypes={','.join(plan['archetypes'])} "
        f"packs={','.join(plan['selected_rule_packs'])} "
        f"entry_points={len(plan['entry_points'])} out={out_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

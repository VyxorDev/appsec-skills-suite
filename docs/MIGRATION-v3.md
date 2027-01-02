# Migration Guide: v2.9.0 → v3.0.0

`v3.0.0` stabilizes the output schema, improves precision and autofix safety, lowers onboarding friction, and documents the semver policy going forward. All `v2.x` finding JSON records and CLI subcommands remain compatible.

## What changed

- **Expanded precision benchmark (`evals/benchmark/corpus.json`):** Grew from 8 cases (2 rule packs) to 32 golden TP/FP cases across all 8 rule packs. `shared/benchmark.py` adds `--show-packs`.
- **AST taint precision fix (`shared/ast_taint.py`):** Excludes vendored `_shared/` directories so self-scans and AAIF skill repos no longer emit duplicate taint hits.
- **Autofix confidence & explanations (`shared/autofix.py`):** Each proposed patch includes `confidence` (`high`/`medium`/`low`) and per-transform `explanations`, plus optional `--min-confidence` and `--validate-findings`.
- **Confidence gating on SARIF & PR comments (`shared/export_sarif.py`):** Added `--min-confidence {low,medium,high}` and tagged PR inline review comments with `confidence` (`**[HIGH | conf:high]**`).
- **One-command onboarding (`appsec init`):** Generates ready-to-use MCP configs (`antigravity`, `claude`, `cursor`) using `uvx`/`pipx`/`appsec-mcp`, and SHA-pinned GitHub Actions workflows (`gha`).
- **MCP Registry manifest (`server.json`):** Added official MCP Registry metadata pointing at `appsec-skills-suite==3.0.0` on PyPI.
- **Finding schema locked (`shared/finding-schema.json`):** Marked as stable `v1.0.0` contract (backwards-compatible with `0.1.0`–`0.3.0`) with additive optional `autofix_hint`.
- **Stale count cleanup:** Fixed `appsec.py` help text and CLI eval descriptions that still referenced `28` instead of `29` modules.

## Versioning Policy (`v3.x+`)

A **major** version bump (`v4.0.0`) is triggered only by:
1. Removing or renaming a CLI subcommand or MCP tool name.
2. Breaking required fields or types in `shared/finding-schema.json` or SARIF 2.1.0 output structure.
3. Dropping supported Python versions or adding runtime dependencies.

Additive optional fields, new rule packs, precision fixes, and new CLI flags ship in **minor** or **patch** releases.

## MCP Tool Consolidation Review (All 21 Read-Only Tools)

No tools were removed in `v3.0.0`. Every tool maps cleanly to a single read-only capability:

| Area | MCP Tool | Overlap / Guidance |
| --- | --- | --- |
| Skills | `list_skills`, `get_skill_playbook` | Distinct (discovery vs. playbook read). |
| SAST | `scan_snippet`, `scan_directory`, `run_ast_taint` | Distinct (in-memory snippet vs. repo rule scan vs. inter-procedural AST taint). |
| Validation & Fix | `validate_finding`, `propose_autofix` | Complementary; `propose_autofix` stays strictly dry-run over MCP. |
| AI / MCP Supply Chain | `audit_mcp_tools`, `audit_agent_configs`, `audit_nhi` | Distinct (MCP tools/pins vs. IDE hooks vs. Non-Human Identities). |
| Secrets & CI/CD | `scan_secrets`, `audit_workflows` | Distinct (secret scanning vs. GitHub Actions supply chain). |
| API & IaC | `audit_api_contracts`, `audit_iac` | Distinct (OpenAPI/GraphQL vs. Dockerfile/Compose/K8s/Terraform). |
| Dependencies | `analyze_dep_reachability` | Distinct (static reachability + Auto-VEX). |
| BOM & Compliance | `generate_aibom`, `generate_cbom`, `map_security_posture` | Distinct (CycloneDX 1.7 AI-BOM vs. CBOM vs. OWASP/NIST matrix). |
| Governance | `audit_repo_posture`, `audit_licenses`, `generate_threat_model` | Distinct (0–100 score vs. SPDX licenses vs. threat-model dossier). |

## Upgrading

```bash
pip install --upgrade appsec-skills-suite==3.0.0
appsec doctor
appsec init --target antigravity --use uvx
```

Update GitHub Action and `pre-commit` pins from `v2.9.0` to `v3.0.0` when publishing the `v3.0.0` release tag.

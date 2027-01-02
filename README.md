<!-- mcp-name: io.github.VyxorDev/appsec-skills-suite -->

# appsec-skills-suite

Offline, zero-dependency Python 3.11+ toolkit for static AppSec checks, Python AST taint analysis, AI/MCP supply-chain audits, CycloneDX 1.7 BOMs, and a read-only stdio MCP server.

[![PyPI](https://img.shields.io/pypi/v/appsec-skills-suite)](https://pypi.org/project/appsec-skills-suite/)
[![PyPI Provenance](https://img.shields.io/badge/PyPI-OIDC%20%2B%20attestations-2ea44f)](.github/workflows/publish.yml)
[![CI](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/ci.yml/badge.svg)](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/ci.yml)
[![Dogfood AppSec Action](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/dogfood-action.yml/badge.svg)](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/dogfood-action.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)](https://www.python.org/downloads/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-2ea44f)](pyproject.toml)
[![License](https://img.shields.io/github/license/VyxorDev/appsec-skills-suite)](LICENSE)

## 30-second Quick Start

Run instantly with `uvx` / `pipx`, or install from [PyPI](https://pypi.org/project/appsec-skills-suite/) (zero runtime dependencies, OIDC-attested):

```bash
uvx --from appsec-skills-suite appsec doctor
uvx --from appsec-skills-suite appsec init --target antigravity --use uvx
uvx --from appsec-skills-suite appsec scan --repo . --out scan.json
uvx --from appsec-skills-suite appsec autofix --repo . --diff --min-confidence high
```

Or install locally:

```bash
pip install appsec-skills-suite   # or: pipx install appsec-skills-suite
appsec doctor
appsec scan --repo . --out scan.json
appsec map-posture --repo . --framework owasp-agentic-2026
```

Zero-install from a checkout:

```bash
python appsec.py doctor
python appsec.py posture --repo .
python appsec.py taint --repo . --fail-on high
```

Actual output from this repo (see full verified metrics in [BENCHMARKS.md](BENCHMARKS.md)):

```text
$ python appsec.py doctor
DOCTOR: status=ok version=4.0.0 python=3.12.10 mode=repo-checkout packs=8 rules=126 schema_ok=True modules=29/29

$ python appsec.py posture --repo .
POSTURE: score=100/100 checks_passed=6/6
```

## Why this exists

Most AppSec scanners pull in heavy runtimes, Docker images, or hosted API keys, and still miss AI coding-agent risks like MCP tool poisoning, `.claude`/`.cursor` repo-open hooks, and slopsquatted dependencies. This repo keeps **29 shared modules**, **8 rule packs (126 rules, 378 3-file fixtures)**, **21 read-only MCP tools**, **47/47 passing eval suites**, and the BOM/VEX generators in pure Python 3.11+ stdlib so everything runs offline in CI, `pre-commit`, or any local coding client. Live reproducible precision, recall, FPR, and throughput numbers live in [BENCHMARKS.md](BENCHMARKS.md).

## How it fits together

```mermaid
flowchart LR
    subgraph Entrypoints
        CLI["appsec CLI"]
        GHA["GitHub Action"]
        PC["pre-commit"]
        MCP["stdio MCP Server"]
        SK["AAIF Skills"]
    end

    subgraph Engines
        SAST["SAST and AST Taint"]
        AI["AI and MCP Supply-Chain"]
        SEC["Secrets, Workflows, IaC, API"]
        BOM["CycloneDX 1.7 and SLSA v1"]
    end

    subgraph Outputs
        SARIF["SARIF 2.1.0"]
        JSON["JSON / VEX / BOM"]
        TM["Threat Model MD"]
    end

    CLI --> SAST
    CLI --> AI
    CLI --> SEC
    CLI --> BOM
    GHA --> SAST
    PC --> SAST
    PC --> SEC
    MCP --> SAST
    MCP --> AI
    SK --> SAST
    SAST --> SARIF
    AI --> JSON
    SEC --> SARIF
    BOM --> JSON
    SAST --> TM
```

## What it checks

| Area | Modules | Verified numbers |
| --- | --- | --- |
| SAST & AST taint | `scan_rules.py` (`scanner/`), `ast_taint.py` (`taint/`), `comment_stripper.py` | 126 rules in 8 packs (378 3-file fixtures); inter-procedural Python v2 + JS/TS, Go, Rust & Java taint; see [BENCHMARKS.md](BENCHMARKS.md) |
| AI & MCP supply-chain | `audit_agent_configs.py`, `mcp_audit.py`, `audit_nhi.py`, `check_deps.py`, `dep_reachability.py` | 21 read-only MCP tools; `mcp lock`/`verify`, poisoning, shadowing, NHI (`ASI03`), Auto-VEX & upgrade hints |
| Secrets & CI/CD | `scan_secrets.py`, `audit_workflows.py` | Redacted signature + entropy scan; GHA SHA-pin & pwn-request checks |
| API & IaC | `audit_api_contracts.py`, `audit_iac.py` | OpenAPI 3.x, GraphQL SDL, Dockerfile, Compose, K8s, Terraform |
| BOM & compliance | `generate_aibom.py`, `generate_cbom.py`, `generate_provenance.py`, `map_frameworks.py` | CycloneDX 1.7 AI/ML-BOM, CBOM/PQC, SLSA v1.0, VEX, OWASP `ASI01`–`ASI10` & NIST SP 800-218A |
| Governance & autofix | `audit_repo_posture.py`, `audit_licenses.py`, `autofix.py`, `policy_loader.py`, `benchmark.py` | 0–100 repo posture; `--diff`/`--verify-cmd` autofix rollback; baseline expiry; TP/FP benchmark harness |

<details>
<summary>Full CLI reference (29 subcommands)</summary>

| Subcommand | Module (`shared/`) | Category | Purpose |
| --- | --- | --- | --- |
| `scan` | `scan_rules.py` | SAST & PR Guard | Multi-stack rule scanner with baseline, diff, PR-guard, and policy support |
| `taint` | `ast_taint.py` | Deep SAST | Python AST inter-procedural source-to-sink taint analyzer (v2) |
| `secrets` | `scan_secrets.py` | Secrets | Signature + Shannon entropy secrets scanner with strict redaction |
| `ide-audit` | `audit_agent_configs.py` | AI Supply Chain | Zero-click IDE, hidden Unicode, and skill-poisoning scanner |
| `mcp-audit` | `mcp_audit.py` | AI Supply Chain | OWASP MCP03 tool poisoning, shadowing, and v2 rug-pull pinning auditor |
| `mcp-serve` | `mcp_server.py` | MCP Server | Strict stdio JSON-RPC 2.0 MCP server (21 read-only tools) |
| `deps` | `check_deps.py` | Supply Chain | Slopsquatting, typosquatting, `binding.gyp`, and lifecycle-hook checker |
| `reachability` | `dep_reachability.py` | Supply Chain | Static dependency reachability analyzer with CycloneDX 1.7 Auto-VEX |
| `nhi-audit` | `audit_nhi.py` | Identity / NHI | Non-Human Identity inventory, blast-radius, and over-privilege auditor (`ASI03`) |
| `map-posture` | `map_frameworks.py` | Compliance | OWASP Agentic Top 10 (2026 `ASI01`–`ASI10`) + NIST SP 800-218A posture mapper |
| `workflows` | `audit_workflows.py` | CI/CD | Deep GitHub Actions supply-chain and pwn-request auditor |
| `api-audit` | `audit_api_contracts.py` | API Security | OpenAPI 3.x and GraphQL SDL contract linter |
| `iac-audit` | `audit_iac.py` | Infrastructure | Dockerfile, Compose, Kubernetes, and Terraform auditor |
| `aibom` | `generate_aibom.py` | BOM / Compliance | CycloneDX 1.7 AI/ML-BOM generator |
| `cbom` | `generate_cbom.py` | BOM / Compliance | CycloneDX 1.7 CBOM and post-quantum readiness scanner |
| `provenance` | `generate_provenance.py` | BOM / Compliance | Provenance and VEX document generator (pass-through) |
| `posture` | `audit_repo_posture.py` | Governance | OpenSSF-inspired 0–100 repository security posture scorer |
| `licenses` | `audit_licenses.py` | Governance | SPDX license inventory and copyleft policy scanner |
| `autofix` | `autofix.py` | Remediation | Dry-run-by-default safe patch proposer |
| `threat-model` | `generate_threat_model.py` | Synthesis | Unified attack-surface and STRIDE/ASI threat model dossier |
| `profile` | `target_profiler.py` | Pipeline | Stack/archetype profiler and deterministic command planner |
| `triage` | `triage_queue.py` | Pipeline | 1-card small-model micro-triage queue with resumable state |
| `gates` | `check_gates.py` | Pipeline | Mechanical pipeline stage-gate enforcer |
| `sarif` | `export_sarif.py` | Reporting | Schema-gated OASIS SARIF 2.1.0 exporter |
| `validate-finding` | `validate_finding.py` | Validation | Finding JSON Draft 2020-12 schema validator |
| `validate-skill` | `validate_skill.py` | Validation | AAIF `SKILL.md` frontmatter and reference-path linter |
| `policy-check` | `policy_loader.py` | Governance | Validate `.appsec.toml` policy file and print normalized summary |
| `strip-comments` | `comment_stripper.py` | Utility | Line-preserving comment stripper on a target file or stdin |
| `benchmark` | `benchmark.py` | Validation | Rule-pack precision/recall benchmark harness against a golden TP/FP corpus |

Pass `--help` after any subcommand (for example `appsec scan --help`) to see its native flags. Built-in meta commands: `--version`, `list [--json]`, `doctor [--json]`, and `init --target antigravity|claude|cursor|gha|all [--use uvx|pipx|appsec-mcp] [--write]`. Shorthand: `appsec mcp lock` / `appsec mcp verify` forwards to `mcp-audit`.

</details>

## Integrations

### GitHub Actions (SARIF 2.1.0)

Uses the composite [action.yml](action.yml) and uploads SARIF to GitHub Code Scanning:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  appsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: appsec
        uses: VyxorDev/appsec-skills-suite@v4.0.0
        with:
          target: .
          fail-on: high
          sarif-output: appsec-results.sarif
          pr-comments-output: pr-comments.json # optional inline review comment JSON
      - if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.appsec.outputs.sarif-path }}
```

### pre-commit

Defined in [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml):

```yaml
repos:
  - repo: https://github.com/VyxorDev/appsec-skills-suite
    rev: v4.0.0
    hooks:
      - id: appsec-staged-scan
      - id: appsec-secrets
      - id: appsec-agent-configs
      - id: appsec-mcp-audit
      - id: appsec-dep-check
```

### MCP client config

Register the read-only stdio server in Claude Code, Cursor, or Antigravity (`appsec-mcp` if installed via `pip install .`, or point `python` directly at `shared/mcp_server.py`):

```json
{
  "mcpServers": {
    "appsec-skills-suite": {
      "command": "appsec-mcp",
      "args": [],
      "env": {
        "PYTHONUTF8": "1",
        "PYTHONUNBUFFERED": "1"
      }
    }
  }
}
```

### Standalone AAIF skills

Each folder under `skills/` vendors its own `scripts/_shared/` copy and runs without the rest of the repo:

```bash
npx skills add VyxorDev/appsec-skills-suite
```

### Policy and self-integrity

Copy [.appsec.toml.example](.appsec.toml.example) to `.appsec.toml` for org exclusions, severity overrides, license deny lists, and custom regex rules, then validate it with `appsec policy-check --policy .appsec.toml`.

Verify the tracked SHA-256 manifest ([SHA256SUMS](SHA256SUMS)):

```bash
python scripts/build_checksums.py --verify
```

## v3.0.0 highlights

- **Expanded precision benchmark:** 37 golden TP/FP cases across all 8 rule packs (`appsec benchmark --show-packs`), plus vendored `_shared/` exclusion in `ast_taint.py` to remove duplicate findings.
- **Confidence-gated autofix & SARIF:** `autofix.py` tags every proposed patch with `confidence` (`high`/`medium`/`low`) and per-transform `explanations` (`--min-confidence`, `--validate-findings`); `export_sarif.py` adds `--min-confidence` and confidence-tagged PR review comments.
- **One-command onboarding:** `appsec init --target antigravity|claude|cursor|gha|all [--use uvx|pipx|appsec-mcp] [--write]` emits ready-to-use MCP configs and SHA-pinned GitHub Action workflows.
- **MCP Registry manifest:** Added [server.json](server.json) for official MCP Registry discovery (`io.github.VyxorDev/appsec-skills-suite`).
- **Locked schema & migration guide:** `shared/finding-schema.json` is locked as stable `v1.0.0` (backwards-compatible with `0.1.0`–`0.3.0`) with additive optional `autofix_hint`. See [docs/MIGRATION-v3.md](docs/MIGRATION-v3.md).

## Scope and limitations

- `ast_taint.py` tracks inter-procedural flows in Python and uses a lightweight symbol/import index for cross-file JS/TS and Go patterns; it is not a full compiler type-checker.
- Scans are offline and static by default. They do not run exploits or contact package registries unless you explicitly pass `--verify-registries` to `appsec deps`.
- Regex rules are tuned for low false positives. Pair them with code review for authorization and business-logic bugs.

## Development and verification

```bash
python scripts/check_architecture.py    # line limits, stdlib-only, -I -S smoke, sync & checksums
python run_all_evals.py                 # 47/47 eval suites
python shared/benchmark.py --min-precision 0.95 --min-recall 0.95 --max-fpr 0.05 --show-packs
python shared/benchmark.py --engine taint --min-precision 0.95 --min-recall 0.95 --max-fpr 0.05 --show-langs
python evals/regression/run_evals.py    # 126/126 3-file (vuln/patched/benign_edge) rules
python scripts/generate_benchmarks_md.py # regenerate BENCHMARKS.md from live runs
python scripts/sync_shared.py --check   # minimal deps.json vendored copies match shared/
python scripts/build_bundle.py --check  # dist/appsec-suite-bundle matches source
python scripts/build_checksums.py --verify
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for adding rules or changing `shared/`. Report vulnerabilities via [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).

# appsec-skills-suite

[![CI](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/ci.yml/badge.svg)](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/ci.yml)

Zero-dependency, cross-agent coding-agent skills suite for defensive AppSec auditing, incomplete-fix variant hunting, parser boundary QA, exploit-chain verification, and sanitized reporting.

Every skill conforms to the AAIF Agent Skills Open Standard (`agentskills.io`) and exchanges records through one shared contract: [`shared/finding-schema.json`](shared/finding-schema.json) (JSON Schema Draft 2020-12), exportable to **OASIS SARIF 2.1.0**.

## Pipeline Architecture

```mermaid
flowchart LR
    S0["Stage 0: audit-worktree"] --> S1A["Stage 1A: patch-variant-hunter"]
    S0 --> S1B["Stage 1B: boundary-breaker"]
    S1A --> S2["Stage 2: chain-weaver"]
    S1B --> S2
    S2 --> S3["Stage 3: repro-forge"]
    S3 --> VAL["shared/validate_finding.py"]
    VAL --> SARIF["SARIF 2.1.0 (shared/export_sarif.py)"]
```

## Components

| Component | Role | Status |
| --- | --- | --- |
| `shared/finding-schema.json` | Unified JSON Schema (Draft 2020-12) for findings and leads | v1.0.0 Ready |
| `shared/validate_finding.py` | Zero-dependency validator for finding objects and arrays | v1.0.0 Ready |
| `shared/validate_skill.py` | AAIF `SKILL.md` frontmatter and reference-path linter | v1.0.0 Ready |
| `shared/export_sarif.py` | Schema-gated OASIS SARIF 2.1.0 exporter for Code Scanning | v1.0.0 Ready |
| `audit-worktree` | Isolated worktree, agent-rule stripping, hidden-Unicode scan, and `scope.json` | v1.0.0 Ready |
| `patch-variant-hunter` | Patch diff extraction and regex / Python AST sibling variant scan | v1.0.0 Ready |
| `boundary-breaker` | Deterministic text/binary/path corpus and bounded differential QA matrix | v1.0.0 Ready |
| `chain-weaver` | Capability-graph chaining with gadgets, cumulative AND, and skeptic pass | v1.0.0 Ready |
| `repro-forge` | Delta-minimization, path/token/PEM/IP/entropy scrubber, and report templates | v1.0.0 Ready |
| `full-hunt` | Lightweight orchestrator routing Stages 0–5 end to end | v1.0.0 Ready |

## Installation

Install into supported coding agents via the Agent Skills CLI or manual folder copy:

```bash
# Cross-agent CLI
npx skills add VyxorDev/appsec-skills-suite
```

Or copy `skills/<skill-name>/` into your agent's skills directory:
- **Antigravity**: `~/.gemini/config/skills/`
- **Claude Code**: `~/.claude/skills/`
- **Gemini CLI**: `~/.gemini/skills/`
- **Cursor**: `.cursor/skills/`

Requires **Python 3.11+** and `git`. Zero external `pip` dependencies.

## Quickstart

```bash
# Run AAIF linter, schema/SARIF tests, all 5 skill evals, and full E2E pipeline
python run_all_evals.py

# Validate a finding record and export GitHub Code Scanning SARIF 2.1.0
python shared/validate_finding.py evals/schema/valid_finding.json
python shared/export_sarif.py --input evals/schema/valid_finding.json --output report.sarif
```

## Scope & Non-Goals

- Designed strictly for **defensive engineering, QA, and authorized security auditing**.
- Does **not** generate exploit payloads, brute-force tooling, or weaponized attack scripts.
- Static repo files contain zero real local paths, usernames, or secret-like tokens; all dirty scrubber fixtures are synthesized at runtime inside temporary `.tmp/` folders and deleted on exit.

## License

MIT — see [LICENSE](LICENSE).

# appsec-skills-suite

[![CI](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/ci.yml/badge.svg)](https://github.com/VyxorDev/appsec-skills-suite/actions/workflows/ci.yml)

Zero-dependency, cross-agent coding-agent skills suite for defensive AppSec auditing, incomplete-fix variant hunting, parser boundary QA, passive web/API posture checks, exploit-chain verification, and sanitized reporting.

Every skill conforms to the AAIF Agent Skills Open Standard (`agentskills.io`) and exchanges records through [`shared/finding-schema.json`](shared/finding-schema.json), exportable to **OASIS SARIF 2.1.0**.

## Pipeline Architecture (v2.0)

```mermaid
flowchart LR
    S0["Stage 0: audit-worktree + target_profiler"] --> S1A["1A: scan_rules / patch-variant-hunter"]
    S0 --> S1B["1B: boundary-breaker"]
    S0 --> S1C["1C: surface-probe"]
    S1A --> Q["Stage 2: triage_queue (1-card loop)"]
    S1B --> Q
    S1C --> Q
    Q --> S3["Stage 3: chain-weaver"]
    S3 --> S4["Stage 4: repro-forge + check_gates"]
    S4 --> SARIF["Stage 5: SARIF 2.1.0"]
```

## Small-Model Parity Architecture

v2.0 offloads discovery, comment stripping, rule matching, state management, typo checking, and stage gating into deterministic Python scripts so smaller, faster, or local models stay consistent:

- **`shared/target_profiler.py`**: detects archetypes (`python-web`, `js-ts-web`, `api-spec`, `cli-parser`, `systems-native`, `cicd-iac`), selects rule packs, and emits exact `ordered_commands`.
- **`shared/scan_rules.py` + `shared/rule_packs/`**: scans Python, JS/TS, Go/Rust/C/Java, GitHub Actions, and Dockerfiles with stdlib comment stripping.
- **`shared/triage_queue.py`**: serves **one card at a time** with binary YES/NO questions, rejects vague reasons (`< 15` chars), validates canonical capability tags with `difflib` suggestions, updates `known-findings.json` on `FALSE_POSITIVE`, and supports pause/resume + `ESCALATE_TO_LARGE_MODEL`.
- **`shared/check_gates.py`**: mechanically blocks advancing past `prep`, `scan`, `triage`, `chain`, `scrub`, or `sarif` until artifacts, leak checks, and schemas pass.

### Honest Limits
Deterministic offloading eliminates flag guessing, missed stages, malformed schemas, and comment-based noise. Deep multi-file data-flow reasoning, subtle business-logic flaws, and complex authorization models still benefit from marking ambiguous cards `ESCALATE_TO_LARGE_MODEL` for review by a larger model or human engineer.

## Components

| Component | Role | Status |
| --- | --- | --- |
| `shared/finding-schema.json` | Unified JSON Schema (additive v0.2.0, v0.1.0 compatible) | v2.0.0 Ready |
| `shared/target_profiler.py` | Archetype detector, entry-point inventory, exact command planner | v2.0.0 Ready |
| `shared/scan_rules.py` | Multi-stack rule scanner with `comment_stripper.py` | v2.0.0 Ready |
| `shared/triage_queue.py` | 1-card micro-triage queue, resumable state, and escalation packet | v2.0.0 Ready |
| `shared/check_gates.py` | Mechanical stage-gate enforcer | v2.0.0 Ready |
| `shared/validate_skill.py` | AAIF `SKILL.md` frontmatter and reference-path linter | v2.0.0 Ready |
| `shared/export_sarif.py` | Schema-gated OASIS SARIF 2.1.0 exporter | v2.0.0 Ready |
| `audit-worktree` | Isolated worktree, rule stripping, hidden-Unicode scan, `scope.json` | v2.0.0 Ready |
| `patch-variant-hunter` | Patch diffing, Python AST ordering, cross-language `--strip-comments` | v2.0.0 Ready |
| `boundary-breaker` | Deterministic text/binary/path corpus and bounded differential QA | v2.0.0 Ready |
| `surface-probe` | Passive HTTP posture check (`--authorized` lock) & OpenAPI auditor | v2.0.0 Ready |
| `chain-weaver` | Capability-graph chaining, gadgets, `--strict-and`, `--strict-tags` | v2.0.0 Ready |
| `repro-forge` | Delta-minimization, privacy scrubber, and disclosure templates | v2.0.0 Ready |
| `full-hunt` | Orchestrator supporting `--mode small` and `--mode standard` | v2.0.0 Ready |

## Installation

**Default (AAIF / per-skill standalone):** Each `skills/<skill-name>/` vendors its own `scripts/_shared/` helpers (zero runtime downloads) and works completely standalone without root `shared/`.

```bash
npx skills add VyxorDev/appsec-skills-suite
```

Or copy `skills/<skill-name>/` into:
- **Antigravity**: `~/.gemini/config/skills/`
- **Claude Code**: `~/.claude/skills/`
- **Gemini CLI**: `~/.gemini/skills/`
- **Cursor**: `.cursor/skills/`

**Optional all-in-one bundle:** If you prefer a single combined folder, install `dist/appsec-suite-bundle/` (rebuilt via `python scripts/build_bundle.py`).

Requires **Python 3.11+** and `git`. Zero external `pip` dependencies.

## Quickstart

```bash
# Run all 10 automated suites (AAIF, schema/SARIF, 7 skills, parity, E2E pipeline)
python run_all_evals.py

# Profile any target repo and generate exact next commands
python shared/target_profiler.py --repo <target_repo> --out audit_out/audit-plan.json

# Export GitHub Code Scanning SARIF 2.1.0
python shared/export_sarif.py --input audit_out/findings-scrubbed.json --output audit_out/report.sarif

# Verify paired rule regression matrix (Precision / Recall)
python evals/regression/run_evals.py
```

## GitHub Actions (SARIF 2.1.0)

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
        uses: VyxorDev/appsec-skills-suite@v2.2.0
        with:
          target: .
          baseline: .appsec-baseline.json   # optional
          diff-ref: origin/main            # optional PR scoping
          fail-on: high
          sarif-output: appsec-results.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.appsec.outputs.sarif-path }}
```

## Inline Suppressions, Baselines & Git Diff Mode

```bash
# Inline directive on finding line or immediately preceding line
# appsec-ignore: WEB-SQL-001 -- reason: parameterized wrapper verified
# appsec-ignore: WEB-SQL-001, WEB-CMD-001 -- reason: reviewed
# appsec-ignore: ALL -- reason: generated fixture

# Snapshot current findings to a deterministic fp_v1 baseline
python shared/scan_rules.py --repo . --packs auto --write-baseline .appsec-baseline.json --out out.json

# Fail only on net-new high/critical findings in changed lines
python shared/scan_rules.py --repo . --packs auto --baseline .appsec-baseline.json --diff origin/main --fail-on high --out out.json
```

All suppressed hits are preserved in the JSON `suppressed` audit list (`rule_id`, `file`, `line`, `suppression_type`, `reason`) and counted in `suppressed_count`.

## MCP Server (`stdio`, Zero Dependencies)

Add to your Antigravity, Claude Code, or Cursor MCP configuration:

```json
{
  "mcpServers": {
    "appsec-skills-suite": {
      "command": "python",
      "args": ["/path/to/appsec-skills-suite/shared/mcp_server.py"]
    }
  }
}
```

Exposes `list_skills`, `get_skill_playbook`, `scan_snippet`, `scan_directory`, and `validate_finding` over newline-delimited JSON-RPC 2.0 with strict `stdout` isolation.

## Scope & Non-Goals

- Strictly for **defensive engineering, QA, and authorized security auditing**.
- Does **not** generate exploit payloads, brute-force tooling, or weaponized attack scripts.
- Remote HTTP checks in `surface-probe` refuse non-loopback hosts unless `--authorized` is passed.

## License

MIT — see [LICENSE](LICENSE).

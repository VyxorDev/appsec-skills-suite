---
name: full-hunt
description: Orchestrate the end-to-end defensive security audit pipeline across audit-worktree, patch-variant-hunter, boundary-breaker, chain-weaver, repro-forge, and SARIF 2.1.0 export. Use when running a full multi-stage audit against a git repository from isolation through sanitized reporting. Do NOT use when only a single isolated skill task is needed.
license: MIT
compatibility: "Requires Python 3.11+ and git (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "1.0.0"
---

# full-hunt

Lightweight stage router that sequences the standalone skills in `skills/` through [`shared/finding-schema.json`](../../shared/finding-schema.json). Do not duplicate sub-skill rules here — load each sub-skill's `SKILL.md` only when entering its stage.

## Stage Sequence & Gates

| Stage | Sub-Skill | Required Output / Gate |
| --- | --- | --- |
| 0. Isolate | `skills/audit-worktree/SKILL.md` | Detached `<audit_dir>/worktree`, `hygiene-report.json`, `scope.json`, `known-findings.json` |
| 1A. Variants | `skills/patch-variant-hunter/SKILL.md` | `leads-variants.json` (only when a reference patch/commit is supplied) |
| 1B. Boundaries | `skills/boundary-breaker/SKILL.md` | `leads-boundary.json` (when CLI/parser/file surfaces exist in `scope.json`) |
| 2. Chain | `skills/chain-weaver/SKILL.md` | `chains.json` + `chain-findings.json` linking verified/lead primitives and gadgets |
| 3. Repro & Scrub | `skills/repro-forge/SKILL.md` | `scrub.py --json` + `scrub.py --check` exits `0` (`scrubbed: true`) |
| 4. Schema & SARIF | `shared/validate_finding.py`, `shared/export_sarif.py` | Validator exits `0` and SARIF 2.1.0 report written |
| 5. Teardown | `skills/audit-worktree/scripts/prepare_worktree.py cleanup` | Always run in a `finally` step — even if an earlier stage fails |

## Hard Gates

- Never skip Stage 0 isolation or Stage 5 teardown.
- Always pass `scope.json` and `known-findings.json` downstream to reduce noise and duplicates.
- Never proceed to SARIF export or external reporting until `scrub.py --check` and `shared/validate_finding.py` both exit `0`.
- Cap unverified findings at `status: "lead"` and report missing runtime prerequisites honestly instead of guessing.

---
name: full-hunt
description: Orchestrate the end-to-end v2.0 defensive security audit pipeline across audit-worktree, target_profiler, scan_rules, patch-variant-hunter, boundary-breaker, surface-probe, triage_queue, chain-weaver, repro-forge, check_gates, and SARIF 2.1.0 export. Supports --mode small (1-card-at-a-time micro-triage) and --mode standard. Do NOT use when only a single isolated skill task is needed.
license: MIT
compatibility: "Requires Python 3.11+ and git (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "2.6.0"
---

# full-hunt

Lightweight stage router supporting `--mode small` (small/local models via 1-card queue + strict stage gates) and `--mode standard` (full-context agents). Load each sub-skill's `SKILL.md` only when entering its stage.

## Pipeline Stages & Gates

| Stage | Skill / Script | Gate Command |
| --- | --- | --- |
| 0. Isolate & Plan | `skills/audit-worktree/SKILL.md` + `scripts/_shared/target_profiler.py` | `python scripts/_shared/check_gates.py --stage prep --dir <audit_dir>` |
| 1A. Rule Scan / Variants | `scripts/_shared/scan_rules.py` (+ `skills/patch-variant-hunter/SKILL.md` if patch exists) | `python scripts/_shared/check_gates.py --stage scan --dir <audit_dir>` |
| 1B. Boundaries | `skills/boundary-breaker/SKILL.md` (when CLI/parser surfaces exist) | `python scripts/_shared/validate_finding.py <audit_dir>/leads-boundary.json` |
| 1C. Web/API Surface | `skills/surface-probe/SKILL.md` (optional: when URL or OpenAPI spec exists) | `python scripts/_shared/validate_finding.py <audit_dir>/leads-api.json` |
| 2. Micro-Triage (`--mode small`) | `scripts/_shared/triage_queue.py` (`init` → loop `next`/`record` → `export`) | `python scripts/_shared/check_gates.py --stage triage --dir <audit_dir>` |
| 3. Chain Discovery | `skills/chain-weaver/SKILL.md` (`--strict-and --strict-tags`) | `python scripts/_shared/check_gates.py --stage chain --dir <audit_dir>` |
| 4. Scrub & Repro | `skills/repro-forge/SKILL.md` | `python scripts/_shared/check_gates.py --stage scrub --dir <audit_dir>` |
| 5. SARIF Export | `scripts/_shared/export_sarif.py` | `python scripts/_shared/check_gates.py --stage sarif --dir <audit_dir>` |
| 6. Teardown (Always) | `skills/audit-worktree/scripts/prepare_worktree.py cleanup` | Mandatory even if an earlier stage fails |

## Mode Rules

- **`--mode small`**: Follow `ordered_commands` in `<audit_dir>/audit-plan.json`. Triage **one card at a time** via `triage_queue.py next` / `record`. Mark complex or cross-file cards `ESCALATE_TO_LARGE_MODEL` so `export` writes them to `escalations.json`.
- **`--mode standard`**: May review batched findings in context while still running every `check_gates.py` command and `scrub.py --check`.

## Hard Stop Rule

If any stage command or `check_gates.py` exits != `0`, **STOP** immediately, report exact stderr / `NEXT_COMMAND`, and run Stage 6 teardown when aborting.

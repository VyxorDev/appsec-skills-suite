---
name: chain-weaver
description: Stitch discrete findings, functional gadgets, and audit leads into multi-step exploit or impact chains using a deterministic capability graph with canonical tag validation, cumulative AND preconditions, and a skeptic disproof pass. Use when assessing chained severity or boundary escalation. Do NOT use for initial code scanning, fuzzing, or single-bug fixes.
license: MIT
compatibility: "Requires Python 3.11+ (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "2.0.0"
---

# chain-weaver

Connects findings and functional gadgets into cycle-safe multi-step impact chains using canonical tags from `references/capability-taxonomy.md`.

## Small-Model Execution Steps

### 1. Discover Chains With Strict Tag Validation
```bash
python skills/chain-weaver/scripts/chain_graph.py \
  --input <audit_dir>/primitives.json \
  --output <audit_dir>/chains.json \
  --emit-findings <audit_dir>/chain-findings.json \
  --max-depth 4 \
  --strict-and \
  --strict-tags
```
**STOP:** If `--strict-tags` fails, replace typos using the printed `Did you mean:` suggestion — never invent new tags. Load [references/capability-taxonomy.md](references/capability-taxonomy.md) when normalizing raw notes.

### 2. Skeptic Disproof Pass
Load [references/skeptic-checklist.md](references/skeptic-checklist.md). Try to break every hop (`DROP` broken chains, `DOWNGRADE` unproven assumptions).

### 3. Validate Schema Output
```bash
python shared/validate_finding.py <audit_dir>/chain-findings.json
```
**STOP:** If exit != `0`, fix the reported field error before continuing.

## Hard Anti-Hallucination Gate

- Never invent multi-step chains purely in prose without running `chain_graph.py`.
- Never mark a chain `status: "verified"` unless every single hop has concrete code or runtime proof; otherwise keep `status: "lead"`.

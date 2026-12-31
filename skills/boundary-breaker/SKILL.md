---
name: boundary-breaker
description: Run defensive parser, CLI, file-ingestion, UTF-8 BOM, path-normalization, and hang QA using a deterministic local corpus and bounded differential matrix. Use when testing CLI tools, file readers, or parsers on malformed inputs. Do NOT use for web app pentesting, patch-variant diffing, or exploit chaining.
license: MIT
compatibility: "Requires Python 3.11+ (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "2.0.0"
---

# boundary-breaker

Tests parsers, CLI tools, and path handlers against a reproducible boundary corpus with timeouts and safe `repro_command` formatting.

## Small-Model Execution Steps

### 1. Generate Deterministic Corpus
```bash
python skills/boundary-breaker/scripts/boundary_harness.py generate-corpus --profile <text|path|binary|all> --out <audit_dir>/corpus
```
**STOP:** If exit != `0`, stop and report exact stderr. Load [references/edge-case-catalog.md](references/edge-case-catalog.md) only if customizing profiles.

### 2. Run Bounded Differential Matrix
```bash
python skills/boundary-breaker/scripts/boundary_harness.py run-matrix \
  --corpus <audit_dir>/corpus \
  --mode <file|value> \
  --timeout 5 \
  --repo <repo_name> \
  --target-file <rel_path> \
  --known <audit_dir>/known-findings.json \
  --out <audit_dir>/boundary-results.json \
  --emit-findings <audit_dir>/leads-boundary.json \
  -- <target_cmd_with_{file}_or_{value}>
```
**STOP:** If exit != `0`, stop and report exact stderr.

### 3. Validate Findings & Triage
```bash
python shared/validate_finding.py <audit_dir>/leads-boundary.json
```
Load [references/triage-criteria.md](references/triage-criteria.md) to drop clean expected rejections and keep genuine crashes, hangs, or silent differentials.

## Hard Anti-Hallucination Gate

- Never mark an anomaly `status: "verified"` without executing `boundary_harness.py` and observing the exact exit code, diff, or traceback.
- Keep emitted findings at `status: "lead"` and `scrubbed: false` until verified and scrubbed.

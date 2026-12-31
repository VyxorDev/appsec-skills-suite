---
name: boundary-breaker
description: Run defensive parser, CLI, file-ingestion, encoding/UTF-8 BOM, path-normalization, and boundary-input QA using a deterministic local corpus and bounded differential matrix. Use when testing how parsers or CLI handlers behave on malformed bytes, BOM prefixes, Windows/POSIX path quirks, empty/truncated inputs, hangs, or huge lines. Do NOT use for web app pentesting, patch-variant diffing, or exploit chaining.
license: MIT
compatibility: "Requires Python 3.11+ (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "1.0.0"
---

# boundary-breaker

Tests parsers, CLI tools, file readers, and path handlers against a reproducible boundary corpus without heavy fuzzing infrastructure or weaponized payloads.

## Workflow

### 1. Detect Input Surfaces
Inspect `scope.json` (from `audit-worktree`, if available) or target source files to locate CLI entry points, file readers, text/binary parsers, and path normalizers.

### 2. Generate Deterministic Corpus
Create a portable corpus containing safe byte files under `files/` and structured path strings in `path_cases.json` (never creates OS-illegal filenames on disk):

```bash
python skills/boundary-breaker/scripts/boundary_harness.py generate-corpus --profile <text|path|binary|all> --out <corpus_dir>
```

Load [references/edge-case-catalog.md](references/edge-case-catalog.md) only when customizing corpus profiles.

### 3. Run Bounded Differential Matrix
Execute the target command safely (`shell=False`, per-case timeout) against file or value inputs:

```bash
python skills/boundary-breaker/scripts/boundary_harness.py run-matrix \
  --corpus <corpus_dir> \
  --mode <file|value> \
  --timeout 5 \
  --repo <repo_name> \
  --target-file <rel_path> \
  [--known <known-findings.json>] \
  --out <results.json> \
  --emit-findings <leads-boundary.json> \
  -- <target_cmd_with_{file}_or_{value}>
```

The harness flags hangs (`TimeoutExpired`), crashes (negative exit or traceback/panic markers), and silent differential mismatches against clean baseline cases. Emitted `repro_command` values use relative placeholders to avoid leaking local absolute temp paths.

### 4. Triage & Schema Gate
1. Load [references/triage-criteria.md](references/triage-criteria.md) to separate real bugs (unhandled tracebacks, hangs, silent BOM/path corruption) from clean expected rejections.
2. Validate emitted findings (must exit `0`):

```bash
python shared/validate_finding.py <leads-boundary.json>
```

## Hard Anti-Hallucination Gate

- Never mark a boundary anomaly `status: "verified"` unless the exact command, case ID, and observed exit code / diff / traceback were reproduced via `boundary_harness.py`.
- Keep unconfirmed or untriaged anomalies at `status: "lead"`, and discard clean expected rejections (non-zero exit with a clear user-facing error and no traceback).
- Keep `scrubbed: false` until local paths and secrets are sanitized.

## References

- [references/edge-case-catalog.md](references/edge-case-catalog.md) — encoding, path normalization, and structural/numeric boundary cases
- [references/triage-criteria.md](references/triage-criteria.md) — Crash / Hang / Silent Differential vs Expected Clean Error matrix

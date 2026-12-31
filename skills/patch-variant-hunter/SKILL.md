---
name: patch-variant-hunter
description: Audit a repository for incomplete fixes and unpatched sibling code paths from a git commit, PR diff, or CVE patch using deterministic diff extraction, Python AST structural matching, and cross-language comment stripping. Use when a reference fix exists. Do NOT use for blind scanning without a patch, fuzzing, or exploit chaining.
license: MIT
compatibility: "Requires Python 3.11+ and git (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "2.0.0"
---

# patch-variant-hunter

Turns a known security fix into a deterministic sink-minus-guard sibling scan with remediation diffs.

## Small-Model Execution Steps

### 1. Extract Exact Patch Context
```bash
python skills/patch-variant-hunter/scripts/variant_helper.py extract-patch --repo <target_repo> --commit <ref> --out <audit_dir>/patch-context.json
```
**STOP:** If exit != `0`, stop and report exact stderr. Never guess diff hunks.

### 2. Run Deterministic Sibling Scan
Optionally read `selected_rule_packs` / `entry_points` from `<audit_dir>/audit-plan.json` (if present). Then run:

```bash
python skills/patch-variant-hunter/scripts/variant_helper.py scan-siblings \
  --repo <audit_dir>/worktree \
  --pattern "<sink_regex>" \
  --exclude-guard "<guard_regex>" \
  --ast-python \
  --strip-comments \
  --scope <audit_dir>/scope.json \
  --known <audit_dir>/known-findings.json \
  --patch-commit <commit_hash> \
  --out <audit_dir>/variant-candidates.json \
  --emit-findings <audit_dir>/leads-variants.json
```
- `--ast-python` enforces real `ast.Call` matching and `guard.lineno < sink.lineno` (plus decorators) on `.py` files.
- `--strip-comments` removes comments across `.js/.ts/.go/.rs/.c/.h/.cpp/.java/.py` before regex matching.

**STOP:** If exit != `0`, stop and report exact stderr.

### 3. Validate Schema & Report
```bash
python shared/validate_finding.py <audit_dir>/leads-variants.json
```
Load [references/variant-patterns.md](references/variant-patterns.md) for wrapper false-positive checks and [references/audit-report-template.md](references/audit-report-template.md) only when drafting the final report.

## Hard Anti-Hallucination Gate

- Never mark a candidate `status: "verified"` solely on regex or AST absence — confirm the guard across callers/middleware first.
- Keep unconfirmed leads at `status: "lead"` and `scrubbed: false`.

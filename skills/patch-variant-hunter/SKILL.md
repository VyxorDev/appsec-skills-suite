---
name: patch-variant-hunter
description: Audit a repository for incomplete fixes and unpatched sibling code paths based on a git commit, PR diff, or CVE patch. Extract the fix's root-cause pattern, scan in-scope siblings deterministically, verify call-path guards, and emit schema-compliant variant leads with remediation diffs. Do NOT use for blind repo-wide scanning without a reference patch, fuzzing, or exploit chaining.
---

# patch-variant-hunter

Finds sibling code paths that missed a security fix by turning a known patch into a deterministic sink-minus-guard search and verifying each candidate in context.

Strictly defensive: report root-cause patterns, missing guards, and suggested remediation diffs. Do not generate exploit payloads or weaponized attack scripts.

## Workflow

### 1. Extract Patch Context
Never guess patch contents from memory. Capture the exact commit metadata, changed files, and unified diff hunks:

```bash
python skills/patch-variant-hunter/scripts/variant_helper.py extract-patch --repo <target_repo> --commit <ref> --out <patch-context.json>
```

### 2. Abstract Root-Cause Pattern
Load [references/variant-patterns.md](references/variant-patterns.md) if helpful, and distill the fix into two explicit regexes:
- **Sink / entry-point pattern** (`--pattern`): what the vulnerable operation or sibling handler looks like.
- **Missing guard pattern** (`--exclude-guard`): what validation, auth check, normalization, or bounds check the patch added.

### 3. Deterministic Sibling Scan
Run the sibling scanner across production scope (reusing `audit-worktree` outputs when available):

```bash
python skills/patch-variant-hunter/scripts/variant_helper.py scan-siblings \
  --repo <target_repo> \
  --pattern "<sink_regex>" \
  --exclude-guard "<guard_regex>" \
  --patch-commit <commit_hash> \
  [--scope <scope.json>] \
  [--known <known-findings.json>] \
  --out <candidates.json> \
  --emit-findings <leads-variants.json>
```

Use `--exclude-files a.py,b.py` to skip already-reviewed paths and `--window <n>` (default `15`) to tune the guard search window.

### 4. Semantic Verification & Schema Gate
1. Inspect every candidate in context—check callers, middleware, decorators, and shared wrappers to eliminate false positives where the guard runs upstream.
2. Validate emitted findings against the shared contract (must exit `0`):

```bash
python shared/validate_finding.py <leads-variants.json>
```

3. Load [references/audit-report-template.md](references/audit-report-template.md) when writing the side-by-side "Original Fix vs Unpatched Sibling" summary and remediation diff.

## Hard Anti-Hallucination Gate

- **Never mark a sibling candidate `status: "verified"` solely on regex absence.**
- Confirm the missing guard across the candidate's actual call path (check callers, middleware, decorators, and base classes first).
- If call-path reachability or upstream enforcement is unconfirmed, keep `status: "lead"` and list the exact verification step needed.
- Keep `scrubbed: false` until local paths and secrets are confirmed removed.

## References

- [references/variant-patterns.md](references/variant-patterns.md) — common incomplete-fix classes and wrapper/middleware false-positive checks
- [references/audit-report-template.md](references/audit-report-template.md) — side-by-side report template with remediation diff block

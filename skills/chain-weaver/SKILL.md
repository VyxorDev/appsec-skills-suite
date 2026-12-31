---
name: chain-weaver
description: Stitch low, info, or medium findings, audit notes, and SARIF leads into multi-step exploit or impact chains using a deterministic capability graph and skeptic disproof pass. Use when combining separate findings to assess chained severity or trust-boundary escalation. Do NOT use for initial code scanning, fuzzing, or generating single-bug fixes.
---

# chain-weaver

Links discrete findings into reproducible multi-step impact chains without fabricating connections or overstating severity.

## Workflow

### 1. Primitive Normalization
Load [references/capability-taxonomy.md](references/capability-taxonomy.md). Convert raw audit notes, finding JSON records, or SARIF leads into a JSON array of normalized primitives.

Each primitive requires:
- `id`: unique identifier (e.g. `F-01`)
- `title`: short summary
- `requires`: array of canonical capability tags needed to trigger this step (empty array if entry point)
- `provides`: array of canonical capability tags gained after this step
- `base_severity`: `info` | `low` | `medium` | `high` | `critical`
- `target`: `{repo, commit, file, line_start, line_end, symbol}`
- `evidence`: `{summary, repro_command, observed_output, patch_reference}`
- Optional: `boundary_from`, `boundary_to` (from the taxonomy trust-boundary list)

Use only tags from the taxonomy so edges match deterministically.

### 2. Deterministic Chain Discovery
Never invent multi-step paths purely in prose. Run the graph engine:

```bash
python skills/chain-weaver/scripts/chain_graph.py --input <primitives.json> --output <chains.json> --max-depth 4
```

Optional flags:
- `--mermaid`: print a Mermaid `flowchart LR` of discovered chains
- `--emit-findings <findings.json>`: write schema-compliant finding records
- `--scrubbed`: set `scrubbed: true` only after confirming no local paths or secrets remain

### 3. Mandatory Skeptic Disproof Pass
Load [references/skeptic-checklist.md](references/skeptic-checklist.md) and try to break every edge in each candidate chain (cookie flags, auth gates, token format mismatch, network reachability, user-interaction friction).

- **DROP** any chain with a broken or impossible hop.
- **DOWNGRADE** any chain that relies on unproven assumptions or unrealistic preconditions, and record the exact assumption to test.

### 4. Emit & Schema Gate
Export surviving chains as unified finding records and validate against the shared schema:

```bash
python skills/chain-weaver/scripts/chain_graph.py --input <primitives.json> --output <chains.json> --emit-findings <findings.json> --max-depth 4
python shared/validate_finding.py <findings.json>
```

`validate_finding.py` must exit `0` before sharing or handing off findings.

## Hard Anti-Hallucination Gate

- Never mark a chain `status: "verified"` unless **every single hop** has concrete code or runtime proof.
- If any hop is inferred, assumed, or unconfirmed, cap the record at `status: "lead"` and list the exact assumption that must be verified.
- Never populate `repro_command` or `observed_output` unless actually executed and observed; otherwise keep them `null`.
- Never set `scrubbed: true` if any local filesystem path, username, token, or secret remains in the JSON.

## References

- [references/capability-taxonomy.md](references/capability-taxonomy.md) — canonical capability tags and trust-boundary levels
- [references/skeptic-checklist.md](references/skeptic-checklist.md) — link-breaking checklist and DROP vs DOWNGRADE rules

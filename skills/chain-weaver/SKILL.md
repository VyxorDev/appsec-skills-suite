---
name: chain-weaver
description: Stitch low, info, or medium findings, functional gadgets, audit notes, and SARIF leads into multi-step exploit or impact chains using a deterministic capability graph with cumulative preconditions and a skeptic disproof pass. Use when combining separate findings to assess chained severity or trust-boundary escalation. Do NOT use for initial code scanning, fuzzing, or generating single-bug fixes.
license: MIT
compatibility: "Requires Python 3.11+ (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "1.0.0"
---

# chain-weaver

Links discrete findings and functional gadgets into reproducible multi-step impact chains without fabricating connections or overstating severity.

## Workflow

### 1. Primitive Normalization
Load [references/capability-taxonomy.md](references/capability-taxonomy.md). Convert raw audit notes, finding JSON records, or SARIF leads into a JSON array of normalized primitives.

Each primitive requires:
- `id`, `title`, `requires`, `provides`, `base_severity`, `target`, `evidence`
- Optional: `node_type` (`"vulnerability"` default, or `"gadget"` for intended behavior repurposed as a bridge)
- Optional: `boundary_from`, `boundary_to` (from the taxonomy trust-boundary list)

### 2. Deterministic Chain Discovery
Never invent multi-step paths purely in prose. Run the graph engine:

```bash
python skills/chain-weaver/scripts/chain_graph.py --input <primitives.json> --output <chains.json> --max-depth 4
```

Optional flags:
- `--strict-and`: reject transitions with any unsatisfied extra `requires` tag not yet in cumulative path capabilities
- `--mermaid`: print a Mermaid `flowchart LR` of discovered chains
- `--emit-findings <findings.json>`: write schema-compliant finding records
- `--scrubbed`: set `scrubbed: true` only after confirming no local paths or secrets remain

### 3. Mandatory Skeptic Disproof Pass
Load [references/skeptic-checklist.md](references/skeptic-checklist.md) and try to break every edge in each candidate chain (cookie flags, auth gates, token format mismatch, network reachability, user-interaction friction, and any `entry_assumptions`).

- **DROP** any chain with a broken or impossible hop.
- **DOWNGRADE** any chain relying on unproven assumptions or `entry_assumptions`.

### 4. Emit & Schema Gate
Export surviving chains and validate against the shared schema (must exit `0`):

```bash
python skills/chain-weaver/scripts/chain_graph.py --input <primitives.json> --output <chains.json> --emit-findings <findings.json> --max-depth 4
python shared/validate_finding.py <findings.json>
```

## Hard Anti-Hallucination Gate

- Never mark a chain `status: "verified"` unless **every single hop** has concrete code or runtime proof.
- If any hop is inferred, assumed, or carries `entry_assumptions`, cap at `status: "lead"` and list the exact assumption to verify.
- Never populate `repro_command` or `observed_output` unless actually executed and observed; otherwise keep them `null`.
- Never set `scrubbed: true` if any local filesystem path, username, token, or secret remains in the JSON.

## References

- [references/capability-taxonomy.md](references/capability-taxonomy.md) — canonical capability tags, `gadget` modeling, `entry_assumptions`, and trust-boundary levels
- [references/skeptic-checklist.md](references/skeptic-checklist.md) — link-breaking checklist and DROP vs DOWNGRADE rules

# appsec-skills-suite

Modular, cross-agent coding-agent skills suite for code auditing, AppSec review, and bug/vulnerability hunting.

## Pipeline Architecture

Each skill runs as an independent unit and exchanges structured findings through a single shared contract: [`shared/finding-schema.json`](shared/finding-schema.json) (JSON Schema Draft 2020-12).

```text
worktree / diff / target
        |
        v
  individual skills  --->  finding JSON records  --->  shared/validate_finding.py
        |                                                       |
        +---- chain-weaver links related IDs via chain_links ---+
```

- Zero external Python dependencies (standard library + `pathlib` only).
- Findings record `scrubbed: true` only after local paths and secrets are sanitized.

## Components

| Component | Role | Status |
| --- | --- | --- |
| `shared/finding-schema.json` | Unified JSON Schema (Draft 2020-12) for findings and leads | Ready (v0.1.0) |
| `shared/validate_finding.py` | Zero-dependency CLI validator for single records or arrays | Ready (v0.1.0) |
| `audit-worktree` | Isolate target git repo, strip untrusted agent rules, and map scope | v0.2 (Ready) |
| `patch-variant-hunter` | Search codebases for unpatched variants of known fixes | v0.3 (Ready) |
| `boundary-breaker` | Probe parser, validation, and trust-boundary edge cases | v0.4 (Ready) |
| `chain-weaver` | Link related leads into multi-step impact chains via capability graph | v0.1 (Ready) |
| `repro-forge` | Minimize reproducers, scrub paths/secrets, and draft clean reports | v0.5 (Ready) |
| `full-hunt` | Orchestrator that runs the skills pipeline end to end | Planned |

## Repository Layout

```text
.
├── evals/
│   ├── audit-worktree/        # Dynamic worktree isolation and hygiene evals
│   ├── boundary-breaker/      # Corpus and differential parser harness evals
│   ├── chain-weaver/          # Fixture and automated evals for chain-weaver
│   ├── patch-variant-hunter/  # Dynamic patch extraction and sibling scan evals
│   ├── repro-forge/           # Dirty fixtures and scrubber/schema evals
│   └── schema/                # Smoke-test fixtures for finding-schema.json
├── shared/                    # Shared JSON schema and stdlib validator CLI
├── skills/
│   ├── audit-worktree/        # SKILL.md, scripts/prepare_worktree.py, references/
│   ├── boundary-breaker/      # SKILL.md, scripts/boundary_harness.py, references/
│   ├── chain-weaver/          # SKILL.md, scripts/chain_graph.py, references/
│   ├── patch-variant-hunter/  # SKILL.md, scripts/variant_helper.py, references/
│   └── repro-forge/           # SKILL.md, scripts/scrub.py, references/
├── .gitignore
├── LICENSE
└── README.md
```

## Quick Commands

```bash
# Schema validator smoke tests
python shared/validate_finding.py evals/schema/valid_finding.json
python shared/validate_finding.py evals/schema/invalid_finding.json

# Skill evals
python evals/chain-weaver/run_evals.py
python evals/audit-worktree/run_evals.py
python evals/patch-variant-hunter/run_evals.py
python evals/boundary-breaker/run_evals.py
python evals/repro-forge/run_evals.py
```

`validate_finding.py` accepts either a single finding object or a JSON array of finding objects. Exits `0` on valid input and `1` on invalid input.

## License

MIT — see [LICENSE](LICENSE).

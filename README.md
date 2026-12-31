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
- Skills will live under `skills/` starting in Phase 2.
- Findings record `scrubbed: true` only after local paths and secrets are sanitized.

## Planned Components

| Component | Role | Status |
| --- | --- | --- |
| `shared/finding-schema.json` | Unified JSON Schema (Draft 2020-12) for findings and leads | Ready (v0.1.0) |
| `shared/validate_finding.py` | Zero-dependency CLI validator for single records or arrays | Ready (v0.1.0) |
| `audit-worktree` | Review local diffs and worktree changes for bugs and security risks | Planned |
| `patch-variant-hunter` | Search codebases for unpatched variants of known fixes | Planned |
| `boundary-breaker` | Probe parser, validation, and trust-boundary edge cases | Planned |
| `chain-weaver` | Link related leads into multi-step bug or exploit chains | Planned |
| `repro-forge` | Build minimal, reproducible test cases for reported leads | Planned |
| `full-hunt` | Orchestrator that runs the skills pipeline end to end | Planned |

## Repository Layout

```text
.
├── evals/schema/          # Smoke-test fixtures for finding-schema.json
├── shared/                # Shared JSON schema and stdlib validator CLI
├── skills/                # Placeholder; skills added starting in Phase 2
├── .gitignore
├── LICENSE
└── README.md
```

## Validate a Finding Record

```bash
python shared/validate_finding.py evals/schema/valid_finding.json
python shared/validate_finding.py evals/schema/invalid_finding.json
```

Accepts either a single finding object or a JSON array of finding objects. Exits `0` on valid input and `1` on invalid input.

## License

MIT — see [LICENSE](LICENSE).

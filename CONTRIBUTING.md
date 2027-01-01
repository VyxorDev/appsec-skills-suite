# Contributing

This repo stays zero-dependency Python 3.11+ stdlib only. You do not need to install packages to work on it.

## Local setup

```bash
python appsec.py doctor
python run_all_evals.py
```

All 30 suites in `run_all_evals.py` should pass before opening a PR.

## Single source of truth (`shared/`)

Edit helpers and rule packs in `shared/` first. Do not edit vendored copies inside `skills/*/scripts/_shared/` or `dist/appsec-suite-bundle/` by hand.

After changing files under `shared/`, `skills/`, `scripts/`, `appsec.py`, `pyproject.toml`, `action.yml`, or `.pre-commit-hooks.yaml`, regenerate and verify in this order:

```bash
python scripts/sync_shared.py
python scripts/sync_shared.py --check
python scripts/build_bundle.py
python scripts/build_bundle.py --check
python scripts/build_checksums.py --write
python scripts/build_checksums.py --verify
```

## Adding a rule

New rules go into the matching JSON file under `shared/rule_packs/`. Every rule needs a paired regression fixture in `evals/regression/` with one vulnerable case (must match) and one patched case (must not match).

Verify the matrix:

```bash
python evals/regression/run_evals.py
```

Keep precision and recall at 100.0% on the paired suite.

## Self-checks before opening a PR

```bash
python appsec.py posture --repo .
python appsec.py workflows --repo . --fail-on high
python appsec.py ide-audit --repo . --fail-on high
python run_all_evals.py
```

Security disclosures go through [SECURITY.md](SECURITY.md), not public issues.

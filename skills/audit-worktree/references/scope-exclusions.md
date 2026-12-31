# Scope Exclusions Reference

`scripts/prepare_worktree.py prepare` partitions the isolated worktree into `in_scope` and `excluded` paths inside `scope.json` so audits prioritize production attack surface and CI/CD logic.

## Always Kept In Scope

- `.github/workflows/**` — CI/CD pipelines can leak secrets, run untrusted PR code, or bypass review gates.
- Application source code, API handlers, parsers, auth/crypto code, and runtime configs.
- Infrastructure and container definitions (`Dockerfile`, `docker-compose.yml`, `*.tf`).

## Default Exclusion Patterns

| Reason Tag | Matched Paths / Files | Rationale |
| --- | --- | --- |
| `test_code` | `tests/`, `test/`, `__tests__/`, `spec/`, `specs/` | Test harnesses add noise and false positives (intentional weak keys/mocks) |
| `mock_or_stub` | `mocks/`, `__mocks__/`, `mock/`, `stubs/` | Fake implementations not shipped in production |
| `fixture_data` | `fixtures/`, `fixture/`, `testdata/` | Synthetic sample payloads and test inputs |
| `benchmark` | `benchmarks/`, `benchmark/`, `bench/`, `perf/` | Performance scripts outside runtime request paths |
| `documentation` | `docs/`, `doc/`, `documentation/` | Prose docs rather than executable code |
| `example_code` | `examples/`, `example/`, `samples/`, `demo/`, `demos/` | Non-production sample snippets |
| `vendored_dependency` | `vendor/`, `third_party/`, `third-party/`, `external/` | Upstream code audited separately via SCA/version checks |
| `dependency_or_cache` | `node_modules/`, `.venv/`, `venv/`, `__pycache__/`, tool caches | Installed packages and local caches |
| `build_output` | `dist/`, `build/`, `target/`, `out/`, `coverage/`, `htmlcov/`, `*.min.js`, `*.min.css`, `*.map`, `*.pyc`, `*.pyo` | Compiled/generated artifacts |
| `lockfile` | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, `Pipfile.lock` | Dependency graphs better handled by dedicated SCA tools |

## When to Override

- **Reviewing test-harness security**: include `tests/` if CI runs tests with real credentials or elevated permissions.
- **Reviewing vendored forks**: include `vendor/` or `third_party/` when the repo carries local patches to upstream dependencies.
- **Reviewing docs with copy-paste commands**: check `docs/` or `examples/` separately for insecure recommended defaults or hardcoded secrets.

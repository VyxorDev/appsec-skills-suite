# Benchmarks & Empirical Verification

Generated programmatically by [`scripts/generate_benchmarks_md.py`](scripts/generate_benchmarks_md.py) from live local execution. No metric below is estimated or hardcoded.

## Execution Environment

| Field | Value |
| --- | --- |
| Git commit | `5fcfc9d3ee1bea147dd956f02480cb89f0d086ed` (`5fcfc9d3ee1b`) |
| Timestamp (UTC) | `2027-01-02T16:22:30Z` |
| Python | `3.12.10` |
| OS | `Windows 11 (AMD64)` |

## Architecture Health

| Metric | Value |
| --- | --- |
| `appsec.py` lines | 43 |
| `shared/ast_taint.py` facade lines | 65 |
| `shared/scan_rules.py` facade lines | 90 |
| Max line count (enforced `<= 600` files) | 597 |
| Pre-v4 legacy ceiling exceptions | 8 (ratcheted; cannot grow) |
| Rule packs / total rules | 8 packs / 126 rules |
| 3-file fixture coverage (`vulnerable` + `patched` + `benign_edge`) | 126/126 (378 files) |
| Tracked git files / vendored `_shared/` files | 622 / 59 |
| Non-stdlib runtime imports | 0 |
| Isolated `python -I -S` smoke (`cli_help` / `rule_scan` / `mcp_startup`) | `pass` / `pass` / `pass` |
| `sync_shared.py --check` / `build_checksums.py --check` | `pass` / `pass` |

### Rule Count by Pack

| Pack | Rules |
| --- | ---: |
| `agent_supply_chain` | 15 |
| `agentic_code` | 11 |
| `c_ffi_memory` | 13 |
| `cicd_iac` | 16 |
| `cli_parsers` | 15 |
| `js_ts_frontend` | 15 |
| `systems_go_rust` | 9 |
| `web_api` | 32 |

## Detection Quality & Throughput

### Overall

| Engine | Corpus | Cases | Files | TP | FP | FN | Clean FPR (target <= 0.05) | Precision (target >= 0.95) | Recall | F1 | Throughput |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rule scanner | `corpus.json` | 54 | 69 | 25 | 0 | 0 | 0.0000 (0/8) | 1.0000 | 1.0000 | 1.0000 | 93.9 files/s |
| Taint engine | `taint_corpus.json` | 23 | 25 | 8 | 0 | 0 | 0.0000 (0/5) | 1.0000 | 1.0000 | 1.0000 | 94.0 files/s |

### Rule Scanner Breakdown by Pack

| Pack | TP | FP | FN | Clean FPR | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `agent_supply_chain` | 4 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `agentic_code` | 2 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `c_ffi_memory` | 2 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `cicd_iac` | 4 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `cli_parsers` | 3 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `js_ts_frontend` | 4 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `systems_go_rust` | 2 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `web_api` | 4 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |

### Taint Engine Breakdown by Language

| Language | TP | FP | FN | Clean FPR | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `go` | 1 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `java` | 1 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `js_ts` | 2 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `python` | 3 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |
| `rust` | 1 | 0 | 0 | 0.0000 (0/1) | 1.0000 | 1.0000 | 1.0000 |

## Full Eval Suite Matrix (47/47 — 133.70s)

| Suite | Status | Duration |
| --- | --- | ---: |
| `aaif-skill-linter` | PASS | 0.14s |
| `schema-and-sarif` | PASS | 1.86s |
| `audit-worktree` | PASS | 1.89s |
| `patch-variant-hunter` | PASS | 3.22s |
| `boundary-breaker` | PASS | 4.59s |
| `surface-probe` | PASS | 1.83s |
| `chain-weaver` | PASS | 1.38s |
| `repro-forge` | PASS | 1.86s |
| `small-model-parity` | PASS | 5.99s |
| `rule-regression-matrix` | PASS | 5.00s |
| `c-ffi-memory` | PASS | 6.28s |
| `baseline-and-diff` | PASS | 4.94s |
| `mcp-server-stdio` | PASS | 0.80s |
| `mcp-audit-and-pins` | PASS | 1.25s |
| `dep-slopsquat-check` | PASS | 0.84s |
| `ast-taint-engine` | PASS | 0.42s |
| `cbom-pqc-readiness` | PASS | 0.56s |
| `api-contracts` | PASS | 0.56s |
| `iac-auditor` | PASS | 0.38s |
| `provenance-and-vex` | PASS | 0.88s |
| `posture-and-licenses` | PASS | 0.98s |
| `safe-autofix` | PASS | 0.62s |
| `policy-and-rich-sarif` | PASS | 0.83s |
| `agent-configs` | PASS | 0.59s |
| `secrets-engine` | PASS | 0.81s |
| `aibom-cdx17` | PASS | 0.51s |
| `gha-workflows` | PASS | 0.42s |
| `self-integrity` | PASS | 0.53s |
| `unified-cli` | PASS | 5.64s |
| `standalone-install` | PASS | 5.38s |
| `e2e-pipeline` | PASS | 7.38s |
| `mcp-poisoning-and-drift` | PASS | 2.99s |
| `nhi-inventory-audit` | PASS | 0.92s |
| `ast-taint-v2-interproc` | PASS | 1.47s |
| `dep-reachability-vex` | PASS | 2.36s |
| `framework-posture-matrix` | PASS | 1.91s |
| `benchmark-harness` | PASS | 1.06s |
| `v29-hardening-units` | PASS | 4.11s |
| `v3-release-checks` | PASS | 1.19s |
| `redos-guard` | PASS | 0.22s |
| `v32-engineering-checks` | PASS | 1.92s |
| `v33-features` | PASS | 7.72s |
| `v34-features` | PASS | 14.36s |
| `v35-features` | PASS | 5.75s |
| `v36-features` | PASS | 5.45s |
| `v37-features` | PASS | 5.05s |
| `v38-reasoning` | PASS | 8.88s |

## Live Pinned OSS Benchmarks

Measured via `python scripts/benchmark_oss.py --run-live --out evals/benchmark/oss_results.json` against pinned 40-char commit SHAs:

| Repo | Commit | Kind | Files | Merged Findings | Findings/File | CWE Recall | Rate |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `pallets_flask` | `49943b5a9441` | `clean-oss` | 80 | 23 | 0.2875 | n/a (clean) | 37.6 files/s |
| `psf_requests` | `c184a0aa7339` | `clean-oss` | 62 | 2 | 0.0323 | n/a (clean) | 29.2 files/s |
| `expressjs_express` | `2b4068713894` | `clean-oss` | 106 | 5 | 0.0472 | n/a (clean) | 107.7 files/s |
| `OWASP_NodeGoat` | `c5cb68a7084e` | `vulnerable-ref` | 75 | 9 | 0.1200 | 1.0000 (4/4) | 92.3 files/s |
| `we45_Vulnerable-Flask-App` | `b6a4f97afd46` | `vulnerable-ref` | 18 | 9 | 0.5000 | 1.0000 (3/3) | 23.5 files/s |

## Reproduce Locally

```bash
python scripts/check_architecture.py
python shared/benchmark.py --min-precision 0.95 --min-recall 0.95 --max-fpr 0.05 --show-packs
python shared/benchmark.py --engine taint --min-precision 0.95 --min-recall 0.95 --max-fpr 0.05 --show-langs
python run_all_evals.py
python scripts/generate_benchmarks_md.py
# Optional live OSS benchmark (requires network; pinned SHAs):
python scripts/benchmark_oss.py --list
python scripts/benchmark_oss.py --run-live --out oss-bench.json
```

# Benchmarks & Empirical Verification

Generated programmatically by [`scripts/generate_benchmarks_md.py`](scripts/generate_benchmarks_md.py) from live local execution. No metric below is estimated or hardcoded.

## Execution Environment

| Field | Value |
| --- | --- |
| Git commit | `a98e55f8d2a8a1fe1dbf6cbecf17ead42eb0c9c0` (`a98e55f8d2a8`) |
| Timestamp (UTC) | `2027-01-02T16:13:11Z` |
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
| Tracked git files / vendored `_shared/` files | 621 / 59 |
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
| Rule scanner | `corpus.json` | 54 | 69 | 25 | 0 | 0 | 0.0000 (0/8) | 1.0000 | 1.0000 | 1.0000 | 116.4 files/s |
| Taint engine | `taint_corpus.json` | 23 | 25 | 8 | 0 | 0 | 0.0000 (0/5) | 1.0000 | 1.0000 | 1.0000 | 89.0 files/s |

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

## Full Eval Suite Matrix (47/47 — 113.77s)

| Suite | Status | Duration |
| --- | --- | ---: |
| `aaif-skill-linter` | PASS | 0.11s |
| `schema-and-sarif` | PASS | 1.30s |
| `audit-worktree` | PASS | 1.59s |
| `patch-variant-hunter` | PASS | 2.84s |
| `boundary-breaker` | PASS | 4.91s |
| `surface-probe` | PASS | 1.75s |
| `chain-weaver` | PASS | 1.14s |
| `repro-forge` | PASS | 1.92s |
| `small-model-parity` | PASS | 5.36s |
| `rule-regression-matrix` | PASS | 3.00s |
| `c-ffi-memory` | PASS | 4.58s |
| `baseline-and-diff` | PASS | 3.70s |
| `mcp-server-stdio` | PASS | 0.56s |
| `mcp-audit-and-pins` | PASS | 0.86s |
| `dep-slopsquat-check` | PASS | 0.61s |
| `ast-taint-engine` | PASS | 0.31s |
| `cbom-pqc-readiness` | PASS | 0.44s |
| `api-contracts` | PASS | 0.42s |
| `iac-auditor` | PASS | 0.27s |
| `provenance-and-vex` | PASS | 0.56s |
| `posture-and-licenses` | PASS | 0.70s |
| `safe-autofix` | PASS | 0.50s |
| `policy-and-rich-sarif` | PASS | 0.67s |
| `agent-configs` | PASS | 0.49s |
| `secrets-engine` | PASS | 0.73s |
| `aibom-cdx17` | PASS | 0.47s |
| `gha-workflows` | PASS | 0.44s |
| `self-integrity` | PASS | 0.45s |
| `unified-cli` | PASS | 3.94s |
| `standalone-install` | PASS | 3.67s |
| `e2e-pipeline` | PASS | 5.66s |
| `mcp-poisoning-and-drift` | PASS | 2.28s |
| `nhi-inventory-audit` | PASS | 0.77s |
| `ast-taint-v2-interproc` | PASS | 1.14s |
| `dep-reachability-vex` | PASS | 1.83s |
| `framework-posture-matrix` | PASS | 1.44s |
| `benchmark-harness` | PASS | 0.91s |
| `v29-hardening-units` | PASS | 3.42s |
| `v3-release-checks` | PASS | 1.72s |
| `redos-guard` | PASS | 0.22s |
| `v32-engineering-checks` | PASS | 2.22s |
| `v33-features` | PASS | 7.45s |
| `v34-features` | PASS | 14.19s |
| `v35-features` | PASS | 4.42s |
| `v36-features` | PASS | 4.97s |
| `v37-features` | PASS | 5.03s |
| `v38-reasoning` | PASS | 7.81s |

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

# Benchmarks & Empirical Verification

Generated programmatically by [`scripts/generate_benchmarks_md.py`](scripts/generate_benchmarks_md.py) from live local execution. No metric below is estimated or hardcoded.

## Execution Environment

| Field | Value |
| --- | --- |
| Git commit | `c57d1a019465ca57f7fec019d811159d34556215` (`c57d1a019465`) |
| Timestamp (UTC) | `2027-01-02T16:04:12Z` |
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
| Tracked git files / vendored `_shared/` files | 618 / 59 |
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
| Rule scanner | `corpus.json` | 54 | 69 | 25 | 0 | 0 | 0.0000 (0/8) | 1.0000 | 1.0000 | 1.0000 | 192.2 files/s |
| Taint engine | `taint_corpus.json` | 23 | 25 | 8 | 0 | 0 | 0.0000 (0/5) | 1.0000 | 1.0000 | 1.0000 | 177.3 files/s |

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

## Full Eval Suite Matrix (47/47 — 95.97s)

| Suite | Status | Duration |
| --- | --- | ---: |
| `aaif-skill-linter` | PASS | 0.09s |
| `schema-and-sarif` | PASS | 1.25s |
| `audit-worktree` | PASS | 1.39s |
| `patch-variant-hunter` | PASS | 2.36s |
| `boundary-breaker` | PASS | 4.50s |
| `surface-probe` | PASS | 1.91s |
| `chain-weaver` | PASS | 1.05s |
| `repro-forge` | PASS | 1.66s |
| `small-model-parity` | PASS | 4.27s |
| `rule-regression-matrix` | PASS | 3.27s |
| `c-ffi-memory` | PASS | 3.83s |
| `baseline-and-diff` | PASS | 3.08s |
| `mcp-server-stdio` | PASS | 0.48s |
| `mcp-audit-and-pins` | PASS | 0.72s |
| `dep-slopsquat-check` | PASS | 0.47s |
| `ast-taint-engine` | PASS | 0.23s |
| `cbom-pqc-readiness` | PASS | 0.34s |
| `api-contracts` | PASS | 0.33s |
| `iac-auditor` | PASS | 0.22s |
| `provenance-and-vex` | PASS | 0.44s |
| `posture-and-licenses` | PASS | 0.56s |
| `safe-autofix` | PASS | 0.38s |
| `policy-and-rich-sarif` | PASS | 0.53s |
| `agent-configs` | PASS | 0.38s |
| `secrets-engine` | PASS | 0.59s |
| `aibom-cdx17` | PASS | 0.38s |
| `gha-workflows` | PASS | 0.30s |
| `self-integrity` | PASS | 0.36s |
| `unified-cli` | PASS | 3.36s |
| `standalone-install` | PASS | 2.95s |
| `e2e-pipeline` | PASS | 4.51s |
| `mcp-poisoning-and-drift` | PASS | 1.78s |
| `nhi-inventory-audit` | PASS | 0.53s |
| `ast-taint-v2-interproc` | PASS | 0.84s |
| `dep-reachability-vex` | PASS | 1.33s |
| `framework-posture-matrix` | PASS | 1.41s |
| `benchmark-harness` | PASS | 0.81s |
| `v29-hardening-units` | PASS | 2.47s |
| `v3-release-checks` | PASS | 0.97s |
| `redos-guard` | PASS | 0.16s |
| `v32-engineering-checks` | PASS | 1.34s |
| `v33-features` | PASS | 4.89s |
| `v34-features` | PASS | 12.11s |
| `v35-features` | PASS | 4.51s |
| `v36-features` | PASS | 4.75s |
| `v37-features` | PASS | 4.53s |
| `v38-reasoning` | PASS | 7.36s |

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

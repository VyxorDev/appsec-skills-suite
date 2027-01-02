#!/usr/bin/env python3
"""Generate BENCHMARKS.md strictly from live execution of evals, benchmarks, and architecture checks."""

from __future__ import annotations

import datetime
import json
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_MD = REPO_ROOT / "BENCHMARKS.md"


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd, cwd=REPO_ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False
    )


def _parse_eval_summary(stdout: str) -> tuple[list[tuple[str, str, str]], str, str]:
    rows: list[tuple[str, str, str]] = []
    total_ratio = "unknown"
    total_time = "unknown"
    in_table = False
    for line in stdout.splitlines():
        if line.strip() == "=== SUMMARY ===":
            in_table = True
            continue
        if not in_table:
            continue
        m_total = re.match(r"^TOTAL\s+(\d+/\d+)\s+([0-9.]+s)$", line.strip())
        if m_total:
            total_ratio, total_time = m_total.group(1), m_total.group(2)
            break
        m_row = re.match(r"^(\S+)\s+(PASS|FAIL)\s+([0-9.]+s)$", line.strip())
        if m_row:
            rows.append((m_row.group(1), m_row.group(2), m_row.group(3)))
    return rows, total_ratio, total_time


def _rule_pack_counts() -> list[tuple[str, int]]:
    out = []
    for pf in sorted((REPO_ROOT / "shared" / "rule_packs").glob("*.json")):
        out.append((pf.stem, len(json.loads(pf.read_text(encoding="utf-8")))))
    return out


def _fixture_coverage() -> tuple[int, int, int]:
    packs = sorted((REPO_ROOT / "shared" / "rule_packs").glob("*.json"))
    total_rules = 0
    complete_3 = 0
    total_files = 0
    for pf in packs:
        for r in json.loads(pf.read_text(encoding="utf-8")):
            total_rules += 1
            fdir = REPO_ROOT / "evals" / "fixtures" / pf.stem / r["id"]
            if fdir.is_dir():
                v = bool(list(fdir.glob("vulnerable.*")))
                p = bool(list(fdir.glob("patched.*")))
                b = bool(list(fdir.glob("benign_edge.*")))
                total_files += int(v) + int(p) + int(b)
                if v and p and b:
                    complete_3 += 1
    return complete_3, total_rules, total_files


def main() -> int:
    git_sha = _run(["git", "rev-parse", "HEAD"]).stdout.strip()
    git_short = git_sha[:12]
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    py_ver = platform.python_version()
    os_info = f"{platform.system()} {platform.release()} ({platform.machine()})"

    # 1. Architecture guardrails
    p_arch = _run([sys.executable, "scripts/check_architecture.py", "--json"])
    arch = json.loads(p_arch.stdout)
    if p_arch.returncode != 0 or not arch.get("passed"):
        print(f"ERROR: check_architecture.py failed:\n{p_arch.stdout}\n{p_arch.stderr}", file=sys.stderr)
        return 1

    # 2. Benchmarks (rules + taint)
    with tempfile.TemporaryDirectory(prefix="appsec-gen-bench-") as td:
        tmp = Path(td)
        rules_json = tmp / "rules.json"
        taint_json = tmp / "taint.json"
        p_rb = _run([
            sys.executable, "shared/benchmark.py",
            "--min-precision", "0.95", "--min-recall", "0.95", "--max-fpr", "0.05",
            "--show-packs", "--out", str(rules_json),
        ])
        if p_rb.returncode != 0:
            print(f"ERROR: rules benchmark failed:\n{p_rb.stdout}\n{p_rb.stderr}", file=sys.stderr)
            return 1
        p_tb = _run([
            sys.executable, "shared/benchmark.py",
            "--engine", "taint",
            "--min-precision", "0.95", "--min-recall", "0.95", "--max-fpr", "0.05",
            "--show-langs", "--out", str(taint_json),
        ])
        if p_tb.returncode != 0:
            print(f"ERROR: taint benchmark failed:\n{p_tb.stdout}\n{p_tb.stderr}", file=sys.stderr)
            return 1
        rb = json.loads(rules_json.read_text(encoding="utf-8"))
        tb = json.loads(taint_json.read_text(encoding="utf-8"))

    # 3. Full eval suite
    p_evals = _run([sys.executable, "run_all_evals.py"])
    if p_evals.returncode != 0:
        print(f"ERROR: run_all_evals.py failed:\n{p_evals.stderr}", file=sys.stderr)
        return 1
    eval_rows, total_ratio, total_time = _parse_eval_summary(p_evals.stdout)

    # 4. Pack & fixture counts
    pack_counts = _rule_pack_counts()
    total_rules = sum(c for _, c in pack_counts)
    complete_3, _, total_fix_files = _fixture_coverage()
    tracked_count = len(_run(["git", "ls-files"]).stdout.splitlines())
    vendored_count = len(_run(["git", "ls-files", "skills/*/scripts/_shared/*"]).stdout.splitlines())

    def _line_count(rel: str) -> int:
        return len((REPO_ROOT / rel).read_text(encoding="utf-8").splitlines())

    rov, tov = rb["overall"], tb["overall"]
    lines = [
        "# Benchmarks & Empirical Verification",
        "",
        "Generated programmatically by [`scripts/generate_benchmarks_md.py`](scripts/generate_benchmarks_md.py) from live local execution. No metric below is estimated or hardcoded.",
        "",
        "## Execution Environment",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Git commit | `{git_sha}` (`{git_short}`) |",
        f"| Timestamp (UTC) | `{ts}` |",
        f"| Python | `{py_ver}` |",
        f"| OS | `{os_info}` |",
        "",
        "## Architecture Health",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| `appsec.py` lines | {_line_count('appsec.py')} |",
        f"| `shared/ast_taint.py` facade lines | {_line_count('shared/ast_taint.py')} |",
        f"| `shared/scan_rules.py` facade lines | {_line_count('shared/scan_rules.py')} |",
        f"| Max line count (enforced `<= {arch['max_lines_limit']}` files) | {arch['max_lines_enforced_files']} |",
        f"| Pre-v4 legacy ceiling exceptions | {len(arch['legacy_ceiling_exceptions'])} (ratcheted; cannot grow) |",
        f"| Rule packs / total rules | {len(pack_counts)} packs / {total_rules} rules |",
        f"| 3-file fixture coverage (`vulnerable` + `patched` + `benign_edge`) | {complete_3}/{total_rules} ({total_fix_files} files) |",
        f"| Tracked git files / vendored `_shared/` files | {tracked_count} / {vendored_count} |",
        f"| Non-stdlib runtime imports | {arch['non_stdlib_imports']} |",
        f"| Isolated `python -I -S` smoke (`cli_help` / `rule_scan` / `mcp_startup`) | `{arch['isolated_smoke']['cli_help']}` / `{arch['isolated_smoke']['rule_scan']}` / `{arch['isolated_smoke']['mcp_startup']}` |",
        f"| `sync_shared.py --check` / `build_checksums.py --check` | `{arch['sync_check']}` / `{arch['checksums_check']}` |",
        "",
        "### Rule Count by Pack",
        "",
        "| Pack | Rules |",
        "| --- | ---: |",
    ]
    for pname, cnt in pack_counts:
        lines.append(f"| `{pname}` | {cnt} |")

    lines.extend([
        "",
        "## Detection Quality & Throughput",
        "",
        "### Overall",
        "",
        "| Engine | Corpus | Cases | Files | TP | FP | FN | Clean FPR (target <= 0.05) | Precision (target >= 0.95) | Recall | F1 | Throughput |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| Rule scanner | `{rb['corpus']}` | {rb['cases_run']} | {rb['files_scanned']} | {rov['tp']} | {rov['fp']} | {rov['fn']} | {rov['fpr']:.4f} ({rov['clean_fp']}/{rov['clean_cases']}) | {rov['precision']:.4f} | {rov['recall']:.4f} | {rov['f1']:.4f} | {rb['files_per_sec']} files/s |",
        f"| Taint engine | `{tb['corpus']}` | {tb['cases_run']} | {tb['files_scanned']} | {tov['tp']} | {tov['fp']} | {tov['fn']} | {tov['fpr']:.4f} ({tov['clean_fp']}/{tov['clean_cases']}) | {tov['precision']:.4f} | {tov['recall']:.4f} | {tov['f1']:.4f} | {tb['files_per_sec']} files/s |",
        "",
        "### Rule Scanner Breakdown by Pack",
        "",
        "| Pack | TP | FP | FN | Clean FPR | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for pname, m in rb["by_pack"].items():
        lines.append(
            f"| `{pname}` | {m['tp']} | {m['fp']} | {m['fn']} | {m['fpr']:.4f} ({m['clean_fp']}/{m['clean_cases']}) | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} |"
        )

    lines.extend([
        "",
        "### Taint Engine Breakdown by Language",
        "",
        "| Language | TP | FP | FN | Clean FPR | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for lg, m in tb["by_lang"].items():
        lines.append(
            f"| `{lg}` | {m['tp']} | {m['fp']} | {m['fn']} | {m['fpr']:.4f} ({m['clean_fp']}/{m['clean_cases']}) | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} |"
        )

    lines.extend([
        "",
        f"## Full Eval Suite Matrix ({total_ratio} — {total_time})",
        "",
        "| Suite | Status | Duration |",
        "| --- | --- | ---: |",
    ])
    for sname, sstatus, sdur in eval_rows:
        lines.append(f"| `{sname}` | {sstatus} | {sdur} |")

    oss_path = REPO_ROOT / "evals" / "benchmark" / "oss_results.json"
    if oss_path.is_file():
        oss_data = json.loads(oss_path.read_text(encoding="utf-8"))
        oss_rows = oss_data.get("results", [])
        if oss_rows:
            lines.extend([
                "",
                "## Live Pinned OSS Benchmarks",
                "",
                "Measured via `python scripts/benchmark_oss.py --run-live --out evals/benchmark/oss_results.json` against pinned 40-char commit SHAs:",
                "",
                "| Repo | Commit | Kind | Files | Merged Findings | Findings/File | CWE Recall | Rate |",
                "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |",
            ])
            for r in oss_rows:
                sha12 = str(r.get("commit", ""))[:12]
                if "error" in r:
                    lines.append(f"| `{r.get('repo')}` | `{sha12}` | `{r.get('kind')}` | — | — | — | error | — |")
                else:
                    rec_val = r.get("cwe_recall")
                    rec_str = f"{rec_val:.4f} ({len(r.get('hit_cwes', []))}/{len(r.get('expected_cwes', []))})" if rec_val is not None else "n/a (clean)"
                    lines.append(
                        f"| `{r.get('repo')}` | `{sha12}` | `{r.get('kind')}` | {r.get('files_scanned')} | "
                        f"{r.get('merged_findings')} | {r.get('finding_density_per_file'):.4f} | {rec_str} | {r.get('files_per_sec')} files/s |"
                    )

    lines.extend([
        "",
        "## Reproduce Locally",
        "",
        "```bash",
        "python scripts/check_architecture.py",
        "python shared/benchmark.py --min-precision 0.95 --min-recall 0.95 --max-fpr 0.05 --show-packs",
        "python shared/benchmark.py --engine taint --min-precision 0.95 --min-recall 0.95 --max-fpr 0.05 --show-langs",
        "python run_all_evals.py",
        "python scripts/generate_benchmarks_md.py",
        "# Optional live OSS benchmark (requires network; pinned SHAs):",
        "python scripts/benchmark_oss.py --list",
        "python scripts/benchmark_oss.py --run-live --out oss-bench.json",
        "```",
        "",
    ])

    OUT_MD.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"BENCHMARKS_WRITTEN: out={OUT_MD} evals={total_ratio} time={total_time} rules={total_rules}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

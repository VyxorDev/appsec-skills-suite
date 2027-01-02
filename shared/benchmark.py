#!/usr/bin/env python3
"""Rule-pack & taint precision/recall/FPR/throughput benchmark harness."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ast_taint import scan_repo_taint  # noqa: E402
from scan_rules import _load_rule_packs, scan_repo  # noqa: E402

SCHEMA_VERSION = "1.2.0"
DEFAULT_CORPUS = SCRIPT_DIR.parent / "evals" / "benchmark" / "corpus.json"
DEFAULT_TAINT_CORPUS = SCRIPT_DIR.parent / "evals" / "benchmark" / "taint_corpus.json"


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _metrics(
    tp: int,
    fp: int,
    fn: int,
    *,
    clean_cases: int = 0,
    clean_fp: int = 0,
) -> dict[str, float | int]:
    prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = (clean_fp / clean_cases) if clean_cases > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": max(0, clean_cases - clean_fp),
        "clean_cases": clean_cases,
        "clean_fp": clean_fp,
        "fpr": round(fpr, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
    }


def _materialize_case(case_dir: Path, case: dict[str, Any]) -> list[str]:
    """Write either single-file (`filename`/`content`) or multi-file (`files`) case fixtures."""
    rel_files: list[str] = []
    if isinstance(case.get("files"), dict):
        for rel, content in sorted(case["files"].items()):
            target = case_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(content), encoding="utf-8", newline="\n")
            rel_files.append(target.relative_to(case_dir).as_posix())
    else:
        target = case_dir / str(case["filename"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(case["content"]), encoding="utf-8", newline="\n")
        rel_files.append(target.relative_to(case_dir).as_posix())
    return rel_files


def run_benchmark(
    corpus_path: Path = DEFAULT_CORPUS,
    *,
    min_precision: float = 0.0,
    min_recall: float = 0.0,
    max_fpr: float = 1.0,
) -> dict[str, Any]:
    """Score rule-pack precision, recall, F1, clean-corpus FPR, and throughput."""
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    cases = corpus.get("cases", [])
    if not isinstance(cases, list):
        raise ValueError("Benchmark corpus must contain a 'cases' array.")

    pack_stats: dict[str, dict[str, int]] = {}
    case_results: list[dict[str, Any]] = []
    total_files = 0
    compiled_cache: dict[str, list[dict[str, Any]]] = {}

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="appsec-bench-") as tmp:
        tmp_dir = Path(tmp).resolve()
        for case in cases:
            cid = str(case["id"])
            pack = str(case["pack"])
            expected_rules = set(case.get("expected_rules", []))
            forbidden_rules = set(case.get("forbidden_rules", []))
            is_clean_case = bool(case.get("clean_corpus", False)) or (not expected_rules and not forbidden_rules)
            # Clean-corpus cases fail on ANY hit from the pack (strict FPR check).
            case_dir = tmp_dir / cid
            case_dir.mkdir(parents=True, exist_ok=True)
            rel_files = _materialize_case(case_dir, case)
            total_files += len(rel_files)

            if pack not in compiled_cache:
                compiled_cache[pack] = _load_rule_packs(pack, None)
            rules = compiled_cache[pack]
            candidates, _ = scan_repo(case_dir, cid, rel_files, rules, set(), include_tests=True)
            found_rules = {c["rule_id"] for c in candidates}

            tp = len(expected_rules & found_rules)
            fn = len(expected_rules - found_rules)
            if is_clean_case:
                fp_hits = found_rules if not forbidden_rules else (found_rules & forbidden_rules)
                fp = len(fp_hits)
                clean_fp = 1 if fp_hits else 0
            else:
                fp = len(forbidden_rules & found_rules)
                clean_fp = 0

            st = pack_stats.setdefault(pack, {"tp": 0, "fp": 0, "fn": 0, "clean_cases": 0, "clean_fp": 0})
            st["tp"] += tp
            st["fp"] += fp
            st["fn"] += fn
            if is_clean_case:
                st["clean_cases"] += 1
                st["clean_fp"] += clean_fp

            case_results.append(
                {
                    "id": cid,
                    "pack": pack,
                    "files": len(rel_files),
                    "clean_corpus": is_clean_case,
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                    "found_rules": sorted(found_rules),
                }
            )
    elapsed_s = max(0.0001, time.monotonic() - t0)

    total_tp = sum(s["tp"] for s in pack_stats.values())
    total_fp = sum(s["fp"] for s in pack_stats.values())
    total_fn = sum(s["fn"] for s in pack_stats.values())
    total_clean = sum(s["clean_cases"] for s in pack_stats.values())
    total_clean_fp = sum(s["clean_fp"] for s in pack_stats.values())

    overall = _metrics(total_tp, total_fp, total_fn, clean_cases=total_clean, clean_fp=total_clean_fp)
    by_pack = {
        p: _metrics(s["tp"], s["fp"], s["fn"], clean_cases=s["clean_cases"], clean_fp=s["clean_fp"])
        for p, s in sorted(pack_stats.items())
    }
    passed = (
        overall["precision"] >= min_precision
        and overall["recall"] >= min_recall
        and overall["fpr"] <= max_fpr
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": "rules",
        "corpus": corpus_path.name,
        "cases_run": len(case_results),
        "files_scanned": total_files,
        "elapsed_ms": round(elapsed_s * 1000.0, 2),
        "files_per_sec": round(total_files / elapsed_s, 1),
        "overall": overall,
        "by_pack": by_pack,
        "thresholds": {"min_precision": min_precision, "min_recall": min_recall, "max_fpr": max_fpr},
        "passed": passed,
        "cases": case_results,
    }


def run_taint_benchmark(
    corpus_path: Path = DEFAULT_TAINT_CORPUS,
    *,
    min_precision: float = 0.0,
    min_recall: float = 0.0,
    max_fpr: float = 1.0,
) -> dict[str, Any]:
    """Score ast_taint.py precision, recall, F1, clean-corpus FPR, and throughput."""
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    cases = corpus.get("cases", [])
    if not isinstance(cases, list):
        raise ValueError("Taint benchmark corpus must contain a 'cases' array.")

    lang_stats: dict[str, dict[str, int]] = {}
    case_results: list[dict[str, Any]] = []
    total_files = 0

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="appsec-taint-bench-") as tmp:
        tmp_dir = Path(tmp).resolve()
        for case in cases:
            cid = str(case["id"])
            lang = str(case.get("lang", "unknown"))
            expected_rules = set(case.get("expected_rules", []))
            forbidden_rules = set(case.get("forbidden_rules", []))
            is_clean_case = bool(case.get("clean_corpus", False)) or (not expected_rules and not forbidden_rules)

            case_dir = tmp_dir / cid
            case_dir.mkdir(parents=True, exist_ok=True)
            rel_files = _materialize_case(case_dir, case)
            total_files += len(rel_files)

            rep = scan_repo_taint(case_dir, include_tests=True)
            found_rules = {str(f["rule_id"]) for f in rep["findings"]}

            tp = len(expected_rules & found_rules)
            fn = len(expected_rules - found_rules)
            if is_clean_case:
                fp_hits = found_rules if not forbidden_rules else (found_rules & forbidden_rules)
                fp = len(fp_hits)
                clean_fp = 1 if fp_hits else 0
            else:
                fp = len(forbidden_rules & found_rules)
                clean_fp = 0

            st = lang_stats.setdefault(lang, {"tp": 0, "fp": 0, "fn": 0, "clean_cases": 0, "clean_fp": 0})
            st["tp"] += tp
            st["fp"] += fp
            st["fn"] += fn
            if is_clean_case:
                st["clean_cases"] += 1
                st["clean_fp"] += clean_fp

            case_results.append(
                {
                    "id": cid,
                    "lang": lang,
                    "files": len(rel_files),
                    "clean_corpus": is_clean_case,
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                    "expected_rules": sorted(expected_rules),
                    "forbidden_rules": sorted(forbidden_rules),
                    "found_rules": sorted(found_rules),
                }
            )
    elapsed_s = max(0.0001, time.monotonic() - t0)

    total_tp = sum(s["tp"] for s in lang_stats.values())
    total_fp = sum(s["fp"] for s in lang_stats.values())
    total_fn = sum(s["fn"] for s in lang_stats.values())
    total_clean = sum(s["clean_cases"] for s in lang_stats.values())
    total_clean_fp = sum(s["clean_fp"] for s in lang_stats.values())

    overall = _metrics(total_tp, total_fp, total_fn, clean_cases=total_clean, clean_fp=total_clean_fp)
    by_lang = {
        lg: _metrics(s["tp"], s["fp"], s["fn"], clean_cases=s["clean_cases"], clean_fp=s["clean_fp"])
        for lg, s in sorted(lang_stats.items())
    }
    passed = (
        overall["precision"] >= min_precision
        and overall["recall"] >= min_recall
        and overall["fpr"] <= max_fpr
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": "taint",
        "corpus": corpus_path.name,
        "cases_run": len(case_results),
        "files_scanned": total_files,
        "elapsed_ms": round(elapsed_s * 1000.0, 2),
        "files_per_sec": round(total_files / elapsed_s, 1),
        "overall": overall,
        "by_lang": by_lang,
        "thresholds": {"min_precision": min_precision, "min_recall": min_recall, "max_fpr": max_fpr},
        "passed": passed,
        "cases": case_results,
    }


def run_recall_benchmark(
    repo: Path,
    *,
    expected_cwes: list[str] | None = None,
    packs: str = "auto",
    include_tests: bool = False,
) -> dict[str, Any]:
    """Run scan + taint against a real or sample vulnerable app and measure CWE recall."""
    from export_sarif import dedupe_findings, to_schema_findings  # noqa: E402
    from scan_rules import _collect_files, _to_findings  # noqa: E402

    t0 = time.monotonic()
    rules = _load_rule_packs(packs, None)
    rel_files = _collect_files(repo, None)
    candidates, _ = scan_repo(repo, repo.name, rel_files, rules, set(), include_tests=include_tests)
    scan_recs = _to_findings(candidates, repo.name)
    taint_rep = scan_repo_taint(repo, include_tests=include_tests)
    taint_recs = to_schema_findings(taint_rep["findings"], repo.name, skill_source="ast-taint")
    merged = dedupe_findings(scan_recs + taint_recs)
    elapsed_s = max(0.0001, time.monotonic() - t0)

    found_cwes = sorted({str(r.get("cwe", "")).upper() for r in merged if str(r.get("cwe", "")).upper().startswith("CWE-")})
    found_cwe_set = set(found_cwes)
    exp_norm = sorted({c.strip().upper() for c in (expected_cwes or []) if c.strip()})
    hit_cwes = [c for c in exp_norm if c in found_cwe_set]
    missed_cwes = [c for c in exp_norm if c not in found_cwe_set]
    recall = (len(hit_cwes) / len(exp_norm)) if exp_norm else None

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": "recall",
        "repo": repo.name,
        "files_scanned": len(rel_files),
        "elapsed_ms": round(elapsed_s * 1000.0, 2),
        "files_per_sec": round(len(rel_files) / elapsed_s, 1),
        "scan_findings": len(scan_recs),
        "taint_findings": len(taint_recs),
        "merged_findings": len(merged),
        "found_cwes": found_cwes,
        "expected_cwes": exp_norm,
        "hit_cwes": hit_cwes,
        "missed_cwes": missed_cwes,
        "cwe_recall": round(recall, 4) if recall is not None else None,
        "passed": True,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Score rule-pack or taint precision/recall/FPR against a golden corpus or repo.")
    parser.add_argument("--engine", default="auto", choices=("auto", "rules", "taint"), help="Benchmark engine (default: auto-detect).")
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS), help="Path to golden benchmark corpus JSON.")
    parser.add_argument("--repo", default="", help="Optional vulnerable app repo path for recall benchmark.")
    parser.add_argument("--expected-cwes", default="", help="Comma-separated CWE IDs or JSON file path for --repo mode.")
    parser.add_argument("--packs", default="auto", help="Rule packs for --repo recall mode (default: auto).")
    parser.add_argument("--include-tests", action="store_true", help="Include test files in --repo recall mode.")
    parser.add_argument("--out", help="Optional output path for benchmark report JSON.")
    parser.add_argument("--min-precision", type=float, default=0.8, help="Fail with exit 2 if precision < threshold.")
    parser.add_argument("--min-recall", type=float, default=0.8, help="Fail with exit 2 if recall < threshold.")
    parser.add_argument("--max-fpr", type=float, default=1.0, help="Fail with exit 2 if clean-corpus FPR > threshold.")
    parser.add_argument("--show-packs", action="store_true", help="Print per-pack/per-language breakdown.")
    parser.add_argument("--show-langs", action="store_true", help="Print per-language breakdown for taint mode.")
    args = parser.parse_args(argv)

    if args.repo:
        target_repo = Path(args.repo).resolve()
        if not target_repo.is_dir():
            print(f"ERROR: repo directory not found: {target_repo}", file=sys.stderr)
            return 1
        exp_cwes: list[str] = []
        if args.expected_cwes:
            ep = Path(args.expected_cwes)
            if ep.is_file():
                data = json.loads(ep.read_text(encoding="utf-8"))
                exp_cwes = list(data.get("expected_cwes", data) if isinstance(data, dict) else data)
            else:
                exp_cwes = [x.strip() for x in args.expected_cwes.split(",") if x.strip()]
        report = run_recall_benchmark(target_repo, expected_cwes=exp_cwes, packs=args.packs, include_tests=bool(args.include_tests))
        if args.out:
            out_path = Path(args.out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        rec_str = f"{report['cwe_recall']:.4f}" if report["cwe_recall"] is not None else "n/a"
        print(
            f"RECALL_BENCHMARK: repo={report['repo']} files={report['files_scanned']} "
            f"scan={report['scan_findings']} taint={report['taint_findings']} "
            f"merged={report['merged_findings']} cwes={len(report['found_cwes'])} recall={rec_str} "
            f"rate={report['files_per_sec']} files/s"
        )
        if report["missed_cwes"]:
            print(f"  missed_cwes={','.join(report['missed_cwes'])}")
        return 0

    corpus_path = Path(args.corpus).resolve()
    if args.engine == "taint" and args.corpus == str(DEFAULT_CORPUS):
        corpus_path = DEFAULT_TAINT_CORPUS.resolve()
    if not corpus_path.is_file():
        print(f"ERROR: benchmark corpus not found: {corpus_path}", file=sys.stderr)
        return 1

    engine = args.engine
    if engine == "auto":
        try:
            meta = json.loads(corpus_path.read_text(encoding="utf-8"))
            engine = "taint" if meta.get("engine") == "taint" else "rules"
        except (OSError, json.JSONDecodeError):
            engine = "rules"

    runner = run_taint_benchmark if engine == "taint" else run_benchmark
    report = runner(corpus_path, min_precision=args.min_precision, min_recall=args.min_recall, max_fpr=args.max_fpr)
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    ov = report["overall"]
    label = "TAINT_BENCHMARK" if engine == "taint" else "BENCHMARK"
    print(
        f"{label}: cases={report['cases_run']} files={report['files_scanned']} "
        f"tp={ov['tp']} fp={ov['fp']} fn={ov['fn']} clean_fpr={ov['fpr']:.4f} "
        f"({ov['clean_fp']}/{ov['clean_cases']}) precision={ov['precision']:.4f} "
        f"recall={ov['recall']:.4f} f1={ov['f1']:.4f} rate={report['files_per_sec']} files/s "
        f"passed={report['passed']}"
    )
    if args.show_packs or args.show_langs:
        breakdown = report.get("by_lang") if engine == "taint" else report.get("by_pack")
        key_name = "lang" if engine == "taint" else "pack"
        for name, m in (breakdown or {}).items():
            print(
                f"  {key_name}={name:<20} tp={m['tp']} fp={m['fp']} fn={m['fn']} "
                f"clean_fpr={m['fpr']:.4f} precision={m['precision']:.4f} recall={m['recall']:.4f} f1={m['f1']:.4f}"
            )
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

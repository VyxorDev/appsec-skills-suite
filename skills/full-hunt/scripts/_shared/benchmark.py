#!/usr/bin/env python3
"""Rule-pack precision/recall benchmark harness against a golden TP/FP corpus."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from scan_rules import _load_rule_packs, scan_repo  # noqa: E402

SCHEMA_VERSION = "1.0.0"
DEFAULT_CORPUS = SCRIPT_DIR.parent / "evals" / "benchmark" / "corpus.json"


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def run_benchmark(
    corpus_path: Path = DEFAULT_CORPUS,
    *,
    min_precision: float = 0.0,
    min_recall: float = 0.0,
) -> dict[str, Any]:
    """Score rule-pack precision, recall, and F1 over a golden TP/FP corpus."""
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    cases = corpus.get("cases", [])
    if not isinstance(cases, list):
        raise ValueError("Benchmark corpus must contain a 'cases' array.")

    pack_stats: dict[str, dict[str, int]] = {}
    case_results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="appsec-bench-") as tmp:
        tmp_dir = Path(tmp).resolve()
        for case in cases:
            cid = str(case["id"])
            pack = str(case["pack"])
            filename = str(case["filename"])
            content = str(case["content"])
            expected_rules = set(case.get("expected_rules", []))
            forbidden_rules = set(case.get("forbidden_rules", []))

            case_dir = tmp_dir / cid
            case_dir.mkdir(parents=True, exist_ok=True)
            target_file = case_dir / filename
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text(content, encoding="utf-8", newline="\n")

            rules = _load_rule_packs(pack, None)
            rel_files = [target_file.relative_to(case_dir).as_posix()]
            candidates, _ = scan_repo(case_dir, cid, rel_files, rules, set(), include_tests=True)
            found_rules = {c["rule_id"] for c in candidates}

            tp = len(expected_rules & found_rules)
            fn = len(expected_rules - found_rules)
            fp = len(forbidden_rules & found_rules)

            st = pack_stats.setdefault(pack, {"tp": 0, "fp": 0, "fn": 0})
            st["tp"] += tp
            st["fp"] += fp
            st["fn"] += fn

            case_results.append(
                {
                    "id": cid,
                    "pack": pack,
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                    "found_rules": sorted(found_rules),
                }
            )

    total_tp = sum(s["tp"] for s in pack_stats.values())
    total_fp = sum(s["fp"] for s in pack_stats.values())
    total_fn = sum(s["fn"] for s in pack_stats.values())

    def _metrics(tp: int, fp: int, fn: int) -> dict[str, float | int]:
        prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        return {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
        }

    overall = _metrics(total_tp, total_fp, total_fn)
    by_pack = {p: _metrics(s["tp"], s["fp"], s["fn"]) for p, s in sorted(pack_stats.items())}
    passed = overall["precision"] >= min_precision and overall["recall"] >= min_recall

    return {
        "schema_version": SCHEMA_VERSION,
        "corpus": corpus_path.name,
        "cases_run": len(case_results),
        "overall": overall,
        "by_pack": by_pack,
        "thresholds": {"min_precision": min_precision, "min_recall": min_recall},
        "passed": passed,
        "cases": case_results,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Score rule-pack precision/recall against a golden TP/FP corpus.")
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS), help="Path to golden benchmark corpus JSON.")
    parser.add_argument("--out", help="Optional output path for benchmark report JSON.")
    parser.add_argument("--min-precision", type=float, default=0.8, help="Fail with exit 2 if precision < threshold.")
    parser.add_argument("--min-recall", type=float, default=0.8, help="Fail with exit 2 if recall < threshold.")
    parser.add_argument("--show-packs", action="store_true", help="Print per-pack precision/recall breakdown.")
    args = parser.parse_args(argv)

    corpus_path = Path(args.corpus).resolve()
    if not corpus_path.is_file():
        print(f"ERROR: benchmark corpus not found: {corpus_path}", file=sys.stderr)
        return 1

    report = run_benchmark(
        corpus_path,
        min_precision=args.min_precision,
        min_recall=args.min_recall,
    )
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    ov = report["overall"]
    print(
        f"BENCHMARK: cases={report['cases_run']} tp={ov['tp']} fp={ov['fp']} fn={ov['fn']} "
        f"precision={ov['precision']:.4f} recall={ov['recall']:.4f} f1={ov['f1']:.4f} "
        f"passed={report['passed']}"
    )
    if args.show_packs:
        for pack, m in report["by_pack"].items():
            print(
                f"  pack={pack:<20} tp={m['tp']} fp={m['fp']} fn={m['fn']} "
                f"precision={m['precision']:.4f} recall={m['recall']:.4f} f1={m['f1']:.4f}"
            )
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

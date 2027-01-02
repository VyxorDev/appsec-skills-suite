"""CLI entrypoint for deterministic multi-stack rule-pack scanner."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

from .filter import (
    _compute_diff_changed_lines,
    _evaluate_pr_guard,
    _load_baseline_entries,
    _load_known_fps,
    _run_git_diff,
    _write_baseline,
)
from .loader import (
    DEFAULT_FILE_TIMEOUT_SEC,
    DEFAULT_MAX_FILE_BYTES,
    SCHEMA_VERSION,
    SEVERITY_RANK,
    SHARED_DIR,
    _collect_files,
    _load_rule_packs,
    _matches_any_glob,
)
from .matcher import _to_findings, scan_repo

if str(SHARED_DIR) not in sys.path:
    sys.path.insert(0, str(SHARED_DIR))

from policy_loader import load_policy  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan a repo with deterministic multi-stack rule packs.")
    parser.add_argument("--repo", required=True, help="Path to target repository or worktree.")
    parser.add_argument("--repo-name", help="Optional logical repository name recorded in cards/findings.")
    parser.add_argument("--packs", default="auto", help="Comma-separated rule packs or 'auto'.")
    parser.add_argument("--scope", help="Optional scope.json from audit-worktree.")
    parser.add_argument("--known", help="Optional known-findings.json for fingerprint suppression.")
    parser.add_argument("--baseline", help="Optional baseline JSON path (fp_v1) to suppress existing findings.")
    parser.add_argument("--write-baseline", help="Optional path to write a versioned baseline JSON from active findings.")
    parser.add_argument("--baseline-owner", default="", help="Optional owner recorded on entries when using --write-baseline.")
    parser.add_argument("--baseline-reason", default="", help="Optional suppression reason recorded when using --write-baseline.")
    parser.add_argument("--baseline-expires", default="", help="Optional ISO expiry date (YYYY-MM-DD) when using --write-baseline.")
    parser.add_argument(
        "--prune-baseline",
        action="store_true",
        help="Remove expired or stale (unmatched) entries from --baseline and write back.",
    )
    parser.add_argument("--diff", dest="diff_ref", help="Optional git ref (e.g. origin/main, HEAD~1) to scan only changed lines.")
    parser.add_argument(
        "--pr-guard",
        dest="pr_guard_ref",
        help="Optional git ref to check AI steering-file edits, reason-less suppressions, and test tampering.",
    )
    parser.add_argument("--staged", action="store_true", help="Inspect staged git diff (--cached) for pre-commit scanning and PR guard.")
    parser.add_argument(
        "--fail-on",
        default=None,
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any active finding has severity >= threshold (default: none or policy fail_on).",
    )
    parser.add_argument("--plan", help="Optional audit-plan.json used when --packs auto.")
    parser.add_argument("--policy", help="Optional .appsec.toml policy file (auto-loads <repo>/.appsec.toml if present).")
    parser.add_argument("--include-tests", action="store_true", help="Include test/spec files skipped by default.")
    parser.add_argument("--jobs", type=int, default=1, help="Parallel worker threads (0 = auto CPU count, default: 1).")
    parser.add_argument("--cache", action="store_true", help="Enable incremental hash cache under <repo>/.appsec-cache/.")
    parser.add_argument("--cache-dir", default="", help="Custom incremental cache directory (implies --cache).")
    parser.add_argument("--no-cache", action="store_true", help="Disable incremental cache even if --cache is passed.")
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help="Skip files larger than N bytes (default: 2097152).",
    )
    parser.add_argument(
        "--file-timeout",
        type=float,
        default=DEFAULT_FILE_TIMEOUT_SEC,
        help="Per-file timeout budget in seconds (default: 5.0).",
    )
    parser.add_argument("--timings", action="store_true", help="Print slowest files, slowest rules, and cache/size telemetry.")
    parser.add_argument("--strict", action="store_true", help="Deterministic strict mode: exit 3 if expired/invalid baseline entries exist.")
    parser.add_argument("--max-findings", type=int, default=-1, help="Noise-budget ratchet: exit 2 only if total active findings > N.")
    parser.add_argument(
        "--report-suppressed",
        default="",
        help="Write dedicated JSON report of inline appsec-ignore suppressions with git-blame authors.",
    )
    parser.add_argument("--out", required=True, help="Output path for candidates JSON.")
    parser.add_argument("--emit-cards", help="Optional path to write triage-cards.json array.")
    parser.add_argument("--emit-findings", help="Optional path to write schema-valid findings JSON array.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    repo_name = args.repo_name or repo.name
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    suppressed_list: list[dict[str, Any]] = []
    expired_baseline: list[dict[str, Any]] = []
    policy: dict[str, Any] = {
        "scan": {"exclude_paths": [], "fail_on": None},
        "baseline": {"max_age_days": None, "require_reason": False, "require_owner": False},
        "severity_overrides": {},
        "custom_rules": [],
    }
    try:
        policy_path = Path(args.policy).resolve() if args.policy else (repo / ".appsec.toml")
        policy = load_policy(policy_path)
        rel_files = _collect_files(repo, args.scope)
        exclude_globs = policy["scan"]["exclude_paths"]
        if exclude_globs:
            rel_files = [r for r in rel_files if not _matches_any_glob(r, exclude_globs)]
        known_fps = _load_known_fps(args.known)
        baseline_fps, expired_baseline = _load_baseline_entries(
            args.baseline, policy_baseline=policy.get("baseline")
        )
        diff_lines = None
        if args.diff_ref is not None:
            diff_lines = _compute_diff_changed_lines(repo, args.diff_ref, staged=bool(args.staged))
        elif args.staged:
            diff_lines = _compute_diff_changed_lines(repo, args.pr_guard_ref, staged=True)
        rules = _load_rule_packs(args.packs, args.plan)
        if policy["custom_rules"]:
            rules.extend(policy["custom_rules"])
        matched_baseline_fps: set[str] = set()
        telemetry: dict[str, Any] = {}
        resolved_cache_dir: Path | None = None
        if not args.no_cache:
            if args.cache_dir:
                resolved_cache_dir = Path(args.cache_dir).resolve()
            elif args.cache:
                resolved_cache_dir = (repo / ".appsec-cache").resolve()
        candidates, suppressed = scan_repo(
            repo,
            repo_name,
            rel_files,
            rules,
            known_fps,
            include_tests=bool(args.include_tests),
            baseline_fps=baseline_fps,
            diff_lines=diff_lines,
            suppressed_out=suppressed_list,
            matched_baseline_out=matched_baseline_fps,
            jobs=int(args.jobs),
            cache_dir=resolved_cache_dir,
            max_file_bytes=int(args.max_file_bytes),
            file_timeout=float(args.file_timeout),
            telemetry_out=telemetry,
        )
        if args.prune_baseline and args.baseline:
            bp = Path(args.baseline).resolve()
            bdata = json.loads(bp.read_text(encoding="utf-8"))
            orig_entries = bdata.get("entries", [])
            expired_fps = {e.get("fingerprint") for e in expired_baseline if isinstance(e, dict)}
            kept_entries = [
                e
                for e in orig_entries
                if isinstance(e, dict)
                and e.get("fingerprint") in matched_baseline_fps
                and e.get("fingerprint") not in expired_fps
            ]
            removed_count = len(orig_entries) - len(kept_entries)
            bdata["entries"] = kept_entries
            bp.write_text(json.dumps(bdata, indent=2) + "\n", encoding="utf-8", newline="\n")
            print(f"BASELINE_PRUNED: removed={removed_count} kept={len(kept_entries)} path={bp}")
        if policy["severity_overrides"]:
            for c in candidates:
                if c["rule_id"] in policy["severity_overrides"]:
                    c["severity"] = policy["severity_overrides"][c["rule_id"]]
        if args.pr_guard_ref is not None or args.staged:
            guard_diff_text = _run_git_diff(repo, args.pr_guard_ref, staged=bool(args.staged))
            candidates.extend(_evaluate_pr_guard(repo_name, guard_diff_text, len(candidates)))
        if args.write_baseline:
            _write_baseline(
                args.write_baseline,
                candidates,
                owner=args.baseline_owner.strip(),
                reason=args.baseline_reason.strip(),
                expires_at=args.baseline_expires.strip(),
            )
    except (OSError, json.JSONDecodeError, ValueError, re.error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo_name,
        "packs": args.packs,
        "files_scanned": len(rel_files),
        "rules_loaded": len(rules),
        "suppressed_count": suppressed,
        "suppressed": suppressed_list,
        "expired_baseline_count": len(expired_baseline),
        "expired_baseline": expired_baseline,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "timings": telemetry,
    }
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.report_suppressed:
        inline_items = [s for s in suppressed_list if s.get("suppression_type") == "inline"]
        enriched: list[dict[str, Any]] = []
        for s in inline_items:
            item = dict(s)
            author = ""
            rel_s = str(item.get("file") or "")
            ln_s = int(item.get("line") or 0)
            if rel_s and ln_s >= 1 and (repo / rel_s).is_file():
                try:
                    bp = subprocess.run(
                        ["git", "blame", "-L", f"{ln_s},{ln_s}", "--porcelain", "--", rel_s],
                        cwd=repo,
                        shell=False,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        capture_output=True,
                        timeout=5,
                        check=False,
                    )
                    if bp.returncode == 0:
                        for bl in bp.stdout.splitlines():
                            if bl.startswith("author "):
                                cand_a = bl[7:].strip()
                                if cand_a.lower() != "not committed yet":
                                    author = cand_a
                                break
                except (OSError, subprocess.SubprocessError):
                    pass
            item["author"] = author
            enriched.append(item)
        sp_out = Path(args.report_suppressed).resolve()
        sp_out.parent.mkdir(parents=True, exist_ok=True)
        sp_out.write_text(
            json.dumps(
                {
                    "schema_version": "1.0.0",
                    "repo": repo_name,
                    "inline_suppressed_count": len(enriched),
                    "suppressions": enriched,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    if args.emit_cards:
        cards_path = Path(args.emit_cards).resolve()
        cards_path.parent.mkdir(parents=True, exist_ok=True)
        cards_path.write_text(json.dumps(candidates, indent=2) + "\n", encoding="utf-8")

    if args.emit_findings:
        findings_path = Path(args.emit_findings).resolve()
        findings_path.parent.mkdir(parents=True, exist_ok=True)
        findings_path.write_text(json.dumps(_to_findings(candidates, repo_name), indent=2) + "\n", encoding="utf-8")

    print(
        f"SCANNED: files={len(rel_files)} rules={len(rules)} "
        f"candidates={len(candidates)} suppressed={suppressed} out={out_path}"
    )
    if args.timings and telemetry:
        print(
            f"TIMINGS: total_ms={telemetry['total_ms']} jobs={telemetry['jobs']} bytes={telemetry['total_bytes']} "
            f"cache_hits={telemetry['cache_hits']} cache_misses={telemetry['cache_misses']} "
            f"oversized={telemetry['skipped_oversized_count']} timed_out={telemetry['timed_out_count']}"
        )
        for sf in telemetry["slowest_files"][:5]:
            print(f"  slow_file: {sf['elapsed_ms']:>7.2f}ms  {sf['size_bytes']:>8}B  hit={sf['cache_hit']}  {sf['file']}")
        for sr in telemetry["slowest_rules"][:5]:
            print(f"  slow_rule: {sr['elapsed_ms']:>7.2f}ms  {sr['rule_id']}")

    effective_fail_on = args.fail_on if args.fail_on is not None else (policy["scan"]["fail_on"] or "none")
    if effective_fail_on != "none":
        threshold = SEVERITY_RANK[effective_fail_on]
        if any(SEVERITY_RANK.get(str(c.get("severity", "info")), 0) >= threshold for c in candidates):
            return 2
    if args.max_findings >= 0 and len(candidates) > args.max_findings:
        print(f"RATCHET_FAIL: findings={len(candidates)} max_findings={args.max_findings}", file=sys.stderr)
        return 2
    if args.strict and expired_baseline:
        print(f"STRICT_DRIFT: expired_baseline_count={len(expired_baseline)}", file=sys.stderr)
        return 3
    return 0

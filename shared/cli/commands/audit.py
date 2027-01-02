"""Unified audit orchestration, attestation, and SARIF diff commands."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

from ..common import (
    APP_NAME,
    VERSION,
    _canonical_json_bytes,
    _ensure_shared_on_path,
    _sha256_bytes,
    _sha256_file,
)


def _write_attestation(
    attest_path: Path,
    *,
    repo_name: str,
    report_path: Path,
    checks_run: list[str],
    counts_by_sev: dict[str, int],
    counts_by_src: dict[str, int],
    total: int,
    baseline_path: Path | None = None,
    policy_path: Path | None = None,
    hmac_key_env: str = "",
) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema_version": "1.0.0",
        "tool": APP_NAME,
        "tool_version": VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "repo": repo_name,
        "report_path": report_path.name,
        "report_sha256": _sha256_file(report_path),
        "checks_run": list(checks_run),
        "counts": {
            "total": total,
            "by_severity": counts_by_sev,
            "by_source": counts_by_src,
        },
    }
    if baseline_path and baseline_path.is_file():
        payload["baseline_path"] = baseline_path.name
        payload["baseline_sha256"] = _sha256_file(baseline_path)
    if policy_path and policy_path.is_file():
        payload["policy_path"] = policy_path.name
        payload["policy_sha256"] = _sha256_file(policy_path)
    if hmac_key_env:
        secret = os.environ.get(hmac_key_env, "")
        if not secret:
            raise ValueError(f"HMAC key env var {hmac_key_env!r} is empty or unset.")
        payload["hmac_key_env"] = hmac_key_env
        payload["hmac_sha256"] = hmac.new(
            secret.encode("utf-8"), _canonical_json_bytes(payload), hashlib.sha256
        ).hexdigest()
    payload["manifest_sha256"] = _sha256_bytes(_canonical_json_bytes(payload))
    attest_path.parent.mkdir(parents=True, exist_ok=True)
    attest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    return payload


def _cmd_audit(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="appsec audit",
        description="Run scan + taint + secrets + workflows in one pass, dedupe overlapping hits, and emit SARIF/HTML/JSON.",
    )
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", required=True, help="Output report path (.sarif, .html, .xml, .md, or .json).")
    parser.add_argument("--format", default="sarif", choices=("sarif", "html", "junit", "md", "json"), help="Output format (default: sarif).")
    parser.add_argument("--packs", default="auto", help="Comma-separated rule packs or 'auto'.")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON path (fp_v1).")
    parser.add_argument("--policy", default="", help="Optional .appsec.toml policy file.")
    parser.add_argument("--include-tests", action="store_true", help="Include test/spec files.")
    parser.add_argument("--jobs", type=int, default=1, help="Parallel worker threads for rule scan (0 = auto).")
    parser.add_argument("--cache", action="store_true", help="Enable incremental hash cache under <repo>/.appsec-cache/.")
    parser.add_argument("--no-cache", action="store_true", help="Disable incremental cache.")
    parser.add_argument("--timings", action="store_true", help="Print scan timing telemetry.")
    parser.add_argument("--blame-owners", action="store_true", help="Enrich findings with git-blame last commit authors.")
    parser.add_argument("--step-summary", action="store_true", help="Append Markdown summary table to $GITHUB_STEP_SUMMARY.")
    parser.add_argument("--max-findings", type=int, default=-1, help="Noise-budget ratchet: exit 2 only if total merged findings > N.")
    parser.add_argument("--strict", action="store_true", help="Exit 3 if expired/invalid baseline entries exist.")
    parser.add_argument("--attest", default="", help="Optional path to emit a signed SHA-256 audit attestation manifest.")
    parser.add_argument("--hmac-key-env", default="", help="Optional env var name containing HMAC-SHA256 signing key for --attest.")
    parser.add_argument(
        "--fail-on",
        default=None,
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds severity threshold (default: policy fail_on or none).",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    _ensure_shared_on_path()
    from ast_taint import scan_repo_taint  # noqa: E402
    from audit_workflows import audit_workflow_text  # noqa: E402
    from export_sarif import (  # noqa: E402
        SEVERITY_RANK,
        build_html_report,
        build_junit_xml,
        build_markdown_report,
        build_sarif,
        dedupe_findings,
        enrich_blame_owners,
        to_schema_findings,
    )
    from policy_loader import load_policy  # noqa: E402
    from scan_rules import (  # noqa: E402
        _collect_files,
        _load_baseline_entries,
        _load_rule_packs,
        _matches_any_glob,
        _to_findings,
        scan_repo,
    )
    from scan_secrets import scan_repo_secrets  # noqa: E402

    try:
        policy_path = Path(args.policy).resolve() if args.policy else (repo / ".appsec.toml")
        policy = load_policy(policy_path)
        baseline_path = Path(args.baseline).resolve() if args.baseline else None
        baseline_fps, expired_baseline = _load_baseline_entries(
            str(baseline_path) if baseline_path else None, policy_baseline=policy.get("baseline")
        )
        rel_files = _collect_files(repo, None)
        excl = policy["scan"]["exclude_paths"]
        if excl:
            rel_files = [r for r in rel_files if not _matches_any_glob(r, excl)]
        rules = _load_rule_packs(args.packs, None)
        if policy["custom_rules"]:
            rules.extend(policy["custom_rules"])

        cache_dir = (repo / ".appsec-cache").resolve() if (args.cache and not args.no_cache) else None
        telemetry: dict[str, object] = {}
        cands, suppressed = scan_repo(
            repo, repo.name, rel_files, rules, set(),
            include_tests=bool(args.include_tests), baseline_fps=baseline_fps,
            jobs=int(args.jobs), cache_dir=cache_dir, telemetry_out=telemetry,
        )
        if policy["severity_overrides"]:
            for c in cands:
                if c["rule_id"] in policy["severity_overrides"]:
                    c["severity"] = policy["severity_overrides"][c["rule_id"]]
        scan_recs = _to_findings(cands, repo.name)

        taint_rep = scan_repo_taint(repo, include_tests=bool(args.include_tests))
        taint_recs = to_schema_findings(taint_rep["findings"], repo.name, skill_source="ast-taint")

        sec_findings, _ = scan_repo_secrets(repo, include_tests=bool(args.include_tests))
        sec_recs = to_schema_findings(sec_findings, repo.name, skill_source="scan-secrets", default_category="hardcoded-secret")

        wf_findings: list[dict[str, object]] = []
        wf_dir = repo / ".github" / "workflows"
        if wf_dir.is_dir():
            for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
                if wf.is_file() and not wf.is_symlink():
                    rel_wf = wf.relative_to(repo).as_posix()
                    wf_findings.extend(audit_workflow_text(wf.read_text(encoding="utf-8", errors="replace"), rel_wf))
        wf_recs = to_schema_findings(wf_findings, repo.name, skill_source="audit-workflows", default_category="ci-workflow")

        raw_total = len(scan_recs) + len(taint_recs) + len(sec_recs) + len(wf_recs)
        merged = dedupe_findings(scan_recs + taint_recs + sec_recs + wf_recs)
        if args.blame_owners:
            merged = enrich_blame_owners(merged, repo)
        deduped_count = raw_total - len(merged)

        by_sev: dict[str, int] = {}
        by_src: dict[str, int] = {"scan": len(scan_recs), "taint": len(taint_recs), "secrets": len(sec_recs), "workflows": len(wf_recs)}
        for rec in merged:
            sv = str(rec.get("severity", "medium")).lower()
            by_sev[sv] = by_sev.get(sv, 0) + 1

        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "sarif":
            out_path.write_text(json.dumps(build_sarif(merged, category=f"{APP_NAME}-audit"), indent=2) + "\n", encoding="utf-8")
        elif args.format == "html":
            out_path.write_text(
                build_html_report(merged, repo_name=repo.name, title=f"AppSec Unified Audit — {repo.name}", metadata={"raw_hits": raw_total, "deduped": deduped_count, "suppressed": suppressed}),
                encoding="utf-8",
            )
        elif args.format == "junit":
            out_path.write_text(build_junit_xml(merged, suite_name=f"{APP_NAME}-audit"), encoding="utf-8")
        elif args.format == "md":
            out_path.write_text(build_markdown_report(merged, title=f"AppSec Audit — {repo.name}"), encoding="utf-8")
        else:
            out_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0.0", "repo": repo.name,
                        "checks_run": ["scan", "taint", "secrets", "workflows"],
                        "raw_count": raw_total, "deduped_count": deduped_count,
                        "expired_baseline_count": len(expired_baseline),
                        "finding_count": len(merged), "by_severity": by_sev,
                        "by_source": by_src, "suppressed_count": suppressed,
                        "findings": merged, "timings": telemetry,
                    },
                    indent=2,
                ) + "\n",
                encoding="utf-8",
            )

        if args.step_summary:
            sum_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
            if sum_path:
                sp = Path(sum_path)
                sp.parent.mkdir(parents=True, exist_ok=True)
                with sp.open("a", encoding="utf-8") as fh:
                    fh.write(build_markdown_report(merged, title=f"AppSec Audit — {repo.name}"))

        if args.attest:
            att = _write_attestation(
                Path(args.attest).resolve(), repo_name=repo.name, report_path=out_path,
                checks_run=["scan", "taint", "secrets", "workflows"], counts_by_sev=by_sev,
                counts_by_src=by_src, total=len(merged), baseline_path=baseline_path,
                policy_path=policy_path if policy_path.is_file() else None, hmac_key_env=args.hmac_key_env.strip(),
            )
            print(f"ATTESTED: manifest_sha256={att['manifest_sha256']} out={Path(args.attest).resolve()}")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"AUDIT: repo={repo.name} scan={by_src['scan']} taint={by_src['taint']} "
        f"secrets={by_src['secrets']} workflows={by_src['workflows']} "
        f"deduped={deduped_count} total={len(merged)} format={args.format} out={out_path}"
    )
    if args.timings and telemetry:
        print(f"TIMINGS: total_ms={telemetry.get('total_ms')} cache_hits={telemetry.get('cache_hits')} cache_misses={telemetry.get('cache_misses')}")

    effective_fail = args.fail_on if args.fail_on is not None else (policy["scan"]["fail_on"] or "none")
    if effective_fail != "none":
        threshold = SEVERITY_RANK[effective_fail]
        if any(SEVERITY_RANK.get(str(r.get("severity", "info")).lower(), 0) >= threshold for r in merged):
            return 2
    if args.max_findings >= 0 and len(merged) > args.max_findings:
        print(f"RATCHET_FAIL: findings={len(merged)} max_findings={args.max_findings}", file=sys.stderr)
        return 2
    if args.strict and expired_baseline:
        print(f"STRICT_DRIFT: expired_baseline_count={len(expired_baseline)}", file=sys.stderr)
        return 3
    return 0


def _cmd_attest(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: appsec attest verify --manifest <path> [--report <path>] [--baseline <path>] [--policy <path>] [--require-checks a,b] [--hmac-key-env VAR]")
        return 0
    if argv[0] != "verify":
        print(f"ERROR: unknown attest subcommand {argv[0]!r} (expected 'verify').", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(prog="appsec attest verify", description="Verify SHA-256/HMAC audit attestation manifest and locked inputs.")
    parser.add_argument("--manifest", required=True, help="Path to attestation manifest JSON.")
    parser.add_argument("--report", default="", help="Optional report file path (defaults to sibling manifest report_path).")
    parser.add_argument("--baseline", default="", help="Optional baseline file to verify against baseline_sha256.")
    parser.add_argument("--policy", default="", help="Optional policy file to verify against policy_sha256.")
    parser.add_argument("--require-checks", default="", help="Comma-separated check names required in checks_run.")
    parser.add_argument("--hmac-key-env", default="", help="Env var holding HMAC-SHA256 verification key.")
    args = parser.parse_args(argv[1:])

    mpath = Path(args.manifest).resolve()
    if not mpath.is_file():
        print(f"ERROR: manifest not found: {mpath}", file=sys.stderr)
        return 1
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: invalid manifest JSON: {exc}", file=sys.stderr)
        return 1

    errors: list[str] = []
    recorded_manifest_sha = str(manifest.get("manifest_sha256") or "")
    body_no_sha = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    if not recorded_manifest_sha or _sha256_bytes(_canonical_json_bytes(body_no_sha)) != recorded_manifest_sha:
        errors.append("manifest_sha256 mismatch (manifest tampered)")

    hmac_env = args.hmac_key_env.strip() or str(manifest.get("hmac_key_env") or "")
    if "hmac_sha256" in manifest:
        secret = os.environ.get(hmac_env, "") if hmac_env else ""
        if not secret:
            errors.append(f"missing HMAC key in env var {hmac_env!r}")
        else:
            body_no_sig = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "hmac_sha256")}
            expected_sig = hmac.new(secret.encode("utf-8"), _canonical_json_bytes(body_no_sig), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_sig, str(manifest["hmac_sha256"])):
                errors.append("hmac_sha256 verification failed")

    report_path = Path(args.report).resolve() if args.report else (mpath.parent / str(manifest.get("report_path") or ""))
    if not report_path.is_file():
        errors.append(f"report file missing: {report_path}")
    elif _sha256_file(report_path) != str(manifest.get("report_sha256") or ""):
        errors.append(f"report_sha256 mismatch for {report_path.name}")

    for flag_val, key, label in ((args.baseline, "baseline_sha256", "baseline"), (args.policy, "policy_sha256", "policy")):
        if flag_val:
            fp = Path(flag_val).resolve()
            if not fp.is_file():
                errors.append(f"{label} file missing: {fp}")
            elif _sha256_file(fp) != str(manifest.get(key) or ""):
                errors.append(f"{key} mismatch for {fp.name}")

    if args.require_checks:
        req = {c.strip() for c in args.require_checks.split(",") if c.strip()}
        missing = sorted(req - {str(c) for c in manifest.get("checks_run", [])})
        if missing:
            errors.append(f"required checks skipped: {','.join(missing)}")

    if errors:
        print(f"ATTEST_VERIFY_FAIL: {len(errors)} error(s)", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2
    print(f"ATTEST_VERIFY_PASS: manifest={mpath.name} report={report_path.name} checks={','.join(manifest.get('checks_run', []))}")
    return 0


def _cmd_sarif_diff(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec sarif-diff", description="Compare two SARIF 2.1.0 reports for new, fixed, and persisting findings.")
    parser.add_argument("--old", required=True, help="Baseline SARIF 2.1.0 file.")
    parser.add_argument("--new", required=True, help="Current SARIF 2.1.0 file.")
    parser.add_argument("--history", default="", help="Optional trend history JSON file for MTTR tracking.")
    parser.add_argument("--now", default="", help="Optional ISO timestamp for deterministic MTTR calculation.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument("--fail-on-new", action="store_true", help="Exit 2 if any newly introduced finding exists.")
    args = parser.parse_args(argv)

    old_p, new_p = Path(args.old).resolve(), Path(args.new).resolve()
    if not old_p.is_file() or not new_p.is_file():
        print(f"ERROR: SARIF file not found: {old_p} or {new_p}", file=sys.stderr)
        return 1
    _ensure_shared_on_path()
    from export_sarif import diff_sarif_reports  # noqa: E402

    try:
        old_data = json.loads(old_p.read_text(encoding="utf-8"))
        new_data = json.loads(new_p.read_text(encoding="utf-8"))
        hist_p = Path(args.history).resolve() if args.history else None
        diff = diff_sarif_reports(old_data, new_data, history_path=hist_p, now_iso=args.now.strip() or None)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(diff, indent=2))
    else:
        mttr_s = f"{diff['mttr_hours']:.2f}h" if diff["mttr_hours"] is not None else "n/a"
        print(f"SARIF_DIFF: new={diff['new_count']} fixed={diff['fixed_count']} persisting={diff['persisting_count']} mttr={mttr_s}")
        for item in diff["new"][:10]:
            print(f"  [NEW] {item['ruleId']} {item['file']}:{item['line']}")
        for item in diff["fixed"][:10]:
            print(f"  [FIXED] {item['ruleId']} {item['file']}:{item['line']}")
    return 2 if (args.fail_on_new and diff["new_count"] > 0) else 0

"""Baseline audit and false-positive rule-narrowing suggestion commands."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path


def _cmd_baseline(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: appsec baseline audit --baseline <path> [--warn-days 30] [--json] [--fail-on-expired] [--fail-on-expiring]")
        return 0
    if argv[0] != "audit":
        print(f"ERROR: unknown baseline subcommand {argv[0]!r} (expected 'audit').", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(
        prog="appsec baseline audit",
        description="Inspect baseline entries for expiry warnings, owners, and reasons.",
    )
    parser.add_argument("--baseline", required=True, help="Path to baseline JSON file.")
    parser.add_argument("--warn-days", type=int, default=30, help="Warn when entry expires within N days (default: 30).")
    parser.add_argument("--as-of", default="", help="Optional ISO reference date (YYYY-MM-DD) for deterministic checks.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    parser.add_argument(
        "--webhook-format",
        default="none",
        choices=("none", "slack", "generic"),
        help="Emit Slack or generic webhook JSON payload for expiring/expired entries.",
    )
    parser.add_argument("--fail-on-expired", action="store_true", help="Exit 2 if any entry is expired.")
    parser.add_argument("--fail-on-expiring", action="store_true", help="Exit 2 if any entry is expired or nearing expiration.")
    args = parser.parse_args(argv[1:])

    bpath = Path(args.baseline).resolve()
    if not bpath.is_file():
        print(f"ERROR: baseline file not found: {bpath}", file=sys.stderr)
        return 1
    try:
        data = json.loads(bpath.read_text(encoding="utf-8"))
        today = datetime.date.fromisoformat(args.as_of.strip()[:10]) if args.as_of.strip() else datetime.date.today()
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    entries_out: list[dict[str, object]] = []
    counts = {"active": 0, "expiring_soon": 0, "expired": 0, "no_expiry": 0, "missing_reason": 0, "missing_owner": 0}
    for entry in data.get("entries", []):
        if not isinstance(entry, dict):
            continue
        owner = str(entry.get("owner") or "").strip()
        reason = str(entry.get("reason") or "").strip()
        exp_raw = str(entry.get("expires_at") or "").strip()
        days_left: int | None = None
        status = "no_expiry"
        if exp_raw:
            try:
                exp_date = datetime.date.fromisoformat(exp_raw[:10])
                days_left = (exp_date - today).days
                status = "expired" if days_left < 0 else ("expiring_soon" if days_left <= args.warn_days else "active")
            except ValueError:
                status = "expired"
        counts[status] += 1
        warnings: list[str] = []
        if not reason:
            counts["missing_reason"] += 1
            warnings.append("missing_reason")
        if not owner:
            counts["missing_owner"] += 1
            warnings.append("missing_owner")
        if status == "expired":
            warnings.append("expired")
        elif status == "expiring_soon":
            warnings.append(f"expires_in_{days_left}d")
        entries_out.append({
            "rule_id": entry.get("rule_id", ""), "file": entry.get("file", ""),
            "line": entry.get("line", 0), "owner": owner, "reason": reason,
            "expires_at": exp_raw, "days_to_expiry": days_left, "status": status, "warnings": warnings,
        })

    report = {
        "schema_version": "1.0.0", "baseline": bpath.name, "as_of": today.isoformat(),
        "warn_days": args.warn_days, "summary": counts, "total": len(entries_out), "entries": entries_out,
    }
    if args.webhook_format != "none":
        alert_items = [e for e in entries_out if e["status"] in ("expired", "expiring_soon")]
        lines_txt = [
            f"- `{e['rule_id']}` `{e['file']}:{e['line']}` ({e['status']}, days={e['days_to_expiry']}, owner={e['owner'] or 'unset'})"
            for e in alert_items
        ]
        msg = f"AppSec baseline expiry alert: {len(alert_items)} item(s) expired or expiring within {args.warn_days}d.\n" + "\n".join(lines_txt)
        payload_out: dict[str, object] = (
            {"text": msg, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": msg}}]}
            if args.webhook_format == "slack"
            else {"event": "baseline_expiry", "count": len(alert_items), "warn_days": args.warn_days, "items": alert_items, "message": msg}
        )
        print(json.dumps(payload_out, indent=2))
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"BASELINE_AUDIT: total={report['total']} active={counts['active']} "
            f"expiring_soon={counts['expiring_soon']} expired={counts['expired']} "
            f"no_expiry={counts['no_expiry']} missing_reason={counts['missing_reason']} missing_owner={counts['missing_owner']}"
        )
        for item in entries_out:
            if item["warnings"]:
                d_str = f"{item['days_to_expiry']}d" if item["days_to_expiry"] is not None else "n/a"
                print(
                    f"  [{item['status'].upper()}] {item['rule_id']} {item['file']}:{item['line']} "
                    f"days={d_str} owner={item['owner'] or '<unset>'} reason={item['reason'] or '<unset>'} "
                    f"warnings={','.join(item['warnings'])}"
                )
    if args.fail_on_expired and counts["expired"] > 0:
        return 2
    if args.fail_on_expiring and (counts["expired"] > 0 or counts["expiring_soon"] > 0):
        return 2
    return 0


def _cmd_learn_fp(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec learn-fp", description="Suggest safe rule-narrowing guard diffs from resolved baselines.")
    parser.add_argument("--baseline", required=True, help="Path to baseline JSON file.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    bp = Path(args.baseline).resolve()
    if not bp.is_file():
        print(f"ERROR: baseline not found: {bp}", file=sys.stderr)
        return 1
    entries = json.loads(bp.read_text(encoding="utf-8")).get("entries", [])
    by_rule: dict[str, list[str]] = {}
    for e in entries:
        if isinstance(e, dict) and e.get("rule_id"):
            by_rule.setdefault(str(e["rule_id"]), []).append(str(e.get("file", "")))
    suggestions = [
        {
            "rule_id": rid, "suppressed_count": len(files),
            "suggested_action": f"Review exclude_globs or add context guard for {rid}",
            "sample_files": sorted(set(files))[:5],
        }
        for rid, files in sorted(by_rule.items(), key=lambda x: -len(x[1]))
    ]
    rep = {"schema_version": "1.0.0", "suggestion_count": len(suggestions), "suggestions": suggestions}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"LEARN_FP: suggestions={len(suggestions)}")
        for s in suggestions[:10]:
            print(f"  {s['rule_id']} (n={s['suppressed_count']}): {s['suggested_action']}")
    return 0

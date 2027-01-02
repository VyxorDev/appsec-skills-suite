#!/usr/bin/env python3
"""Small-model 1-card-at-a-time micro-triage queue and resumable audit state manager."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
TAXONOMY_PATH = REPO_ROOT / "skills" / "chain-weaver" / "references" / "capability-taxonomy.md"

ALLOWED_VERDICTS = (
    "CONFIRMED_LEAD",
    "FALSE_POSITIVE",
    "NEEDS_RUNTIME_TEST",
    "ESCALATE_TO_LARGE_MODEL",
)
ALLOWED_SEVERITIES = ("info", "low", "medium", "high", "critical")
MIN_REASON_LEN = 15


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_canonical_capabilities(taxonomy_file: Path = TAXONOMY_PATH) -> list[str]:
    if not taxonomy_file.is_file():
        return []
    tags: list[str] = []
    in_cap_table = False
    for line in taxonomy_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("## Capability Tags"):
            in_cap_table = True
            continue
        if in_cap_table and line.startswith("## "):
            break
        if in_cap_table:
            m = re.match(r"^\|\s*`([a-z0-9_]+)`\s*\|", line)
            if m:
                tags.append(m.group(1))
    return sorted(dict.fromkeys(tags))


def validate_tags(tags: list[str], canonical: list[str]) -> list[str]:
    errors: list[str] = []
    canonical_set = set(canonical)
    for tag in tags:
        if tag not in canonical_set:
            suggestions = difflib.get_close_matches(tag, canonical, n=2, cutoff=0.5)
            hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
            errors.append(f"Unknown capability tag {tag!r}.{hint}")
    return errors


def _load_queue(state_dir: Path) -> list[dict[str, Any]]:
    queue_file = state_dir / "triage-queue.json"
    if not queue_file.is_file():
        raise ValueError(f"Queue not initialized: missing {queue_file}")
    return json.loads(queue_file.read_text(encoding="utf-8"))


def _compute_state(queue: list[dict[str, Any]], completed_stages: list[str] | None = None) -> dict[str, Any]:
    counts: dict[str, int] = {v: 0 for v in ALLOWED_VERDICTS}
    pending = 0
    for card in queue:
        if card.get("status") == "pending":
            pending += 1
        else:
            verdict = card.get("verdict")
            if verdict in counts:
                counts[verdict] += 1
    stages = list(completed_stages or [])
    if pending == 0 and queue and "triage" not in stages:
        stages.append("triage")
    return {
        "schema_version": "0.2.0",
        "current_stage": "triage" if pending > 0 else "chain",
        "completed_stages": stages,
        "total_cards": len(queue),
        "pending": pending,
        "verdicts_counts": counts,
        "escalated_count": counts["ESCALATE_TO_LARGE_MODEL"],
    }


def _append_known_fingerprint(state_dir: Path, fingerprint: str) -> None:
    known_file = state_dir / "known-findings.json"
    if known_file.is_file():
        ledger = json.loads(known_file.read_text(encoding="utf-8"))
    else:
        ledger = {"schema_version": "0.1.0", "known_ids": [], "fingerprints": []}
    fps = ledger.setdefault("fingerprints", [])
    if fingerprint and fingerprint not in fps:
        fps.append(fingerprint)
        fps.sort()
    _atomic_write_json(known_file, ledger)


def _split_csv_tags(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [t.strip() for t in raw.split(",") if t.strip()]


def cmd_init(args: argparse.Namespace) -> int:
    cards_path = Path(args.cards).resolve()
    state_dir = Path(args.state_dir).resolve()
    if not cards_path.is_file():
        print(f"ERROR: cards file not found: {cards_path}", file=sys.stderr)
        return 1

    raw = json.loads(cards_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("candidates"), list):
        items = raw["candidates"]
    elif isinstance(raw, list):
        items = raw
    else:
        print("ERROR: --cards must be a JSON array or object with 'candidates' array.", file=sys.stderr)
        return 1

    reach_map: dict[str, dict[str, Any]] = {}
    if getattr(args, "reachability_json", None):
        rpath = Path(args.reachability_json).resolve()
        if not rpath.is_file():
            print(f"ERROR: reachability JSON not found: {rpath}", file=sys.stderr)
            return 1
        rdata = json.loads(rpath.read_text(encoding="utf-8-sig"))
        for dep in rdata.get("dependencies", []) if isinstance(rdata, dict) else []:
            if isinstance(dep, dict) and dep.get("name"):
                reach_map[str(dep["name"]).lower().replace("_", "-")] = dep

    queue: list[dict[str, Any]] = []
    for idx, item in enumerate(items, start=1):
        card = dict(item)
        card.setdefault("card_id", f"CARD-{idx:04d}")
        card["status"] = "pending"
        card["verdict"] = None
        card["reason"] = None
        card["cited_line"] = None
        pkg = card.get("package")
        if pkg and reach_map:
            dep_info = reach_map.get(str(pkg).lower().replace("_", "-"))
            if dep_info:
                cls = str(dep_info.get("classification", "unknown"))
                card["reachability"] = cls
                qs = list(card.get("triage_questions") or [])
                qs.append(f"Static reachability classified '{pkg}' as '{cls}' (VEX: {dep_info.get('vex_state')}).")
                card["triage_questions"] = qs
        queue.append(card)

    state_dir.mkdir(parents=True, exist_ok=True)
    _atomic_write_json(state_dir / "triage-queue.json", queue)
    state = _compute_state(queue, completed_stages=["prep", "scan"])
    _atomic_write_json(state_dir / "audit-state.json", state)
    print(f"INITIALIZED: total_cards={len(queue)} pending={state['pending']} state_dir={state_dir}")
    return 0


def cmd_next(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir).resolve()
    try:
        queue = _load_queue(state_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    canonical = load_canonical_capabilities()
    for card in queue:
        if card.get("status") == "pending":
            cid = card["card_id"]
            payload = {
                "done": False,
                "card_id": cid,
                "rule_id": card.get("rule_id"),
                "file": card.get("file"),
                "line_start": card.get("line_start"),
                "line_end": card.get("line_end"),
                "symbol": card.get("symbol"),
                "reachability": card.get("reachability"),
                "snippet": card.get("snippet", ""),
                "triage_questions": card.get("triage_questions", []),
                "allowed_verdicts": list(ALLOWED_VERDICTS),
                "allowed_capabilities": canonical,
                "record_command": (
                    f'python shared/triage_queue.py record --state-dir "{args.state_dir}" '
                    f'--card-id {cid} --verdict <VERDICT> --reason "<15+ char evidence reason>"'
                ),
            }
            print(json.dumps(payload, indent=2))
            return 0

    print(json.dumps({"done": True}))
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir).resolve()
    if args.verdict not in ALLOWED_VERDICTS:
        print(f"ERROR: invalid verdict {args.verdict!r}; allowed: {ALLOWED_VERDICTS}", file=sys.stderr)
        return 1

    reason = args.reason.strip()
    if len(reason) < MIN_REASON_LEN:
        print(
            f"ERROR: reason too short ({len(reason)} chars); provide concrete evidence (>= {MIN_REASON_LEN} chars).",
            file=sys.stderr,
        )
        return 1

    if args.severity and args.severity not in ALLOWED_SEVERITIES:
        print(f"ERROR: invalid severity {args.severity!r}; allowed: {ALLOWED_SEVERITIES}", file=sys.stderr)
        return 1

    canonical = load_canonical_capabilities()
    provides = _split_csv_tags(args.provides)
    requires = _split_csv_tags(args.requires)
    tag_errors = validate_tags(provides + requires, canonical)
    if tag_errors:
        for err in tag_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    try:
        queue = _load_queue(state_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    target_card = next((c for c in queue if c.get("card_id") == args.card_id), None)
    if target_card is None:
        print(f"ERROR: card_id {args.card_id!r} not found in queue.", file=sys.stderr)
        return 1

    if args.line is not None:
        ls = int(target_card.get("line_start") or 1)
        le = int(target_card.get("line_end") or ls)
        min_ok = max(1, ls - 20)
        max_ok = le + 20
        if not (min_ok <= args.line <= max_ok):
            print(
                f"ERROR: cited --line {args.line} out of context range [{min_ok}, {max_ok}] for {args.card_id}.",
                file=sys.stderr,
            )
            return 1
        target_card["cited_line"] = args.line

    target_card["status"] = "done"
    target_card["verdict"] = args.verdict
    target_card["reason"] = reason
    if args.provides is not None:
        target_card["capability_provides"] = provides
    if args.requires is not None:
        target_card["capability_requires"] = requires
    if args.severity is not None:
        target_card["severity"] = args.severity

    if args.verdict == "FALSE_POSITIVE":
        _append_known_fingerprint(state_dir, str(target_card.get("fingerprint", "")))

    prev_state_file = state_dir / "audit-state.json"
    prev_stages = ["prep", "scan"]
    if prev_state_file.is_file():
        prev_stages = json.loads(prev_state_file.read_text(encoding="utf-8")).get("completed_stages", prev_stages)

    _atomic_write_json(state_dir / "triage-queue.json", queue)
    new_state = _compute_state(queue, completed_stages=prev_stages)
    _atomic_write_json(prev_state_file, new_state)
    print(f"RECORDED: card_id={args.card_id} verdict={args.verdict} pending={new_state['pending']}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir).resolve()
    state_file = state_dir / "audit-state.json"
    if not state_file.is_file():
        print(f"ERROR: audit-state.json not found in {state_dir}", file=sys.stderr)
        return 1
    print(state_file.read_text(encoding="utf-8").strip())
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir).resolve()
    try:
        queue = _load_queue(state_dir)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    findings: list[dict[str, Any]] = []
    primitives: list[dict[str, Any]] = []
    escalations: list[dict[str, Any]] = []

    for card in queue:
        verdict = card.get("verdict")
        if verdict in ("CONFIRMED_LEAD", "NEEDS_RUNTIME_TEST"):
            fid = f"TRI-{len(findings) + 1:04d}"
            ls = card.get("line_start")
            le = card.get("line_end")
            if isinstance(ls, int) and isinstance(le, int) and le < ls:
                le = ls
            target_obj = {
                "repo": str(card.get("repo") or state_dir.name or "target-repo"),
                "commit": "",
                "file": str(card.get("file", "")),
                "line_start": ls if isinstance(ls, int) else None,
                "line_end": le if isinstance(le, int) else None,
                "symbol": card.get("symbol"),
            }
            ev_obj = {
                "summary": f"[{verdict}] {card.get('reason', '')} (rule {card.get('rule_id', 'manual')})",
                "repro_command": None,
                "observed_output": None,
                "patch_reference": None,
            }
            finding_rec = {
                "schema_version": "0.1.0",
                "id": fid,
                "title": f"[{card.get('rule_id', 'TRIAGE')}] {card.get('title', card['card_id'])}",
                "skill_source": "scan-rules",
                "category": str(card.get("category", "triage-lead")),
                "severity": card.get("severity") if card.get("severity") in ALLOWED_SEVERITIES else "medium",
                "confidence": "medium" if verdict == "CONFIRMED_LEAD" else "low",
                "status": "lead",
                "target": target_obj,
                "evidence": ev_obj,
                "chain_links": [],
                "scrubbed": False,
            }
            if card.get("reachability") in ("reachable", "dev-only", "unused", "unknown"):
                finding_rec["schema_version"] = "0.3.0"
                finding_rec["reachability"] = card["reachability"]
            findings.append(finding_rec)
            primitives.append(
                {
                    "id": fid,
                    "title": str(card.get("title", card["card_id"])),
                    "node_type": "vulnerability",
                    "requires": list(card.get("capability_requires", [])),
                    "provides": list(card.get("capability_provides", [])),
                    "base_severity": card.get("severity") if card.get("severity") in ALLOWED_SEVERITIES else "medium",
                    "target": target_obj,
                    "evidence": ev_obj,
                }
            )
        elif verdict == "ESCALATE_TO_LARGE_MODEL":
            escalations.append(
                {
                    "card_id": card["card_id"],
                    "rule_id": card.get("rule_id"),
                    "file": card.get("file"),
                    "line_start": card.get("line_start"),
                    "line_end": card.get("line_end"),
                    "symbol": card.get("symbol"),
                    "snippet": card.get("snippet", ""),
                    "reason": card.get("reason", ""),
                    "triage_questions": card.get("triage_questions", []),
                }
            )

    _atomic_write_json(Path(args.out_findings).resolve(), findings)
    _atomic_write_json(Path(args.out_primitives).resolve(), primitives)
    _atomic_write_json(Path(args.out_escalations).resolve(), escalations)
    print(
        f"EXPORTED: findings={len(findings)} primitives={len(primitives)} escalations={len(escalations)}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage 1-card-at-a-time micro-triage queue and resumable audit state."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize triage queue and audit-state.json.")
    p_init.add_argument("--cards", required=True, help="Candidates or triage-cards JSON file.")
    p_init.add_argument("--state-dir", required=True, help="Directory holding queue and state files.")
    p_init.add_argument("--reachability-json", help="Optional dep_reachability.py output JSON to annotate DEP-* cards.")
    p_init.set_defaults(func=cmd_init)

    p_next = sub.add_parser("next", help="Return exactly one pending card as JSON.")
    p_next.add_argument("--state-dir", required=True)
    p_next.add_argument("--peek", action="store_true", help="Read next pending card without modifying state.")
    p_next.set_defaults(func=cmd_next)

    p_rec = sub.add_parser("record", help="Record a validated verdict for one card.")
    p_rec.add_argument("--state-dir", required=True)
    p_rec.add_argument("--card-id", required=True)
    p_rec.add_argument("--verdict", required=True, choices=list(ALLOWED_VERDICTS))
    p_rec.add_argument("--reason", required=True, help="Concrete reason (>= 15 chars).")
    p_rec.add_argument("--line", type=int, help="Cited line number within card context range.")
    p_rec.add_argument("--provides", help="Comma-separated canonical capability tags provided.")
    p_rec.add_argument("--requires", help="Comma-separated canonical capability tags required.")
    p_rec.add_argument("--severity", choices=list(ALLOWED_SEVERITIES))
    p_rec.set_defaults(func=cmd_record)

    p_stat = sub.add_parser("status", help="Show current audit-state.json summary.")
    p_stat.add_argument("--state-dir", required=True)
    p_stat.set_defaults(func=cmd_status)

    p_exp = sub.add_parser("export", help="Export findings, chain primitives, and escalations.")
    p_exp.add_argument("--state-dir", required=True)
    p_exp.add_argument("--out-findings", required=True)
    p_exp.add_argument("--out-primitives", required=True)
    p_exp.add_argument("--out-escalations", required=True)
    p_exp.set_defaults(func=cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

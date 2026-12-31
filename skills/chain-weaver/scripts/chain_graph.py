#!/usr/bin/env python3
"""Deterministic capability-graph chain discovery engine for chain-weaver."""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path
from typing import Any

TAXONOMY_PATH = Path(__file__).resolve().parents[1] / "references" / "capability-taxonomy.md"

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
ALLOWED_NODE_TYPES = ("vulnerability", "gadget")

TERMINAL_CAPABILITY_FLOOR: dict[str, int] = {
    "auth_bypass": SEVERITY_RANK["high"],
    "account_takeover": SEVERITY_RANK["high"],
    "admin_access": SEVERITY_RANK["high"],
    "data_exfiltration": SEVERITY_RANK["high"],
    "privilege_escalation": SEVERITY_RANK["high"],
    "rce": SEVERITY_RANK["critical"],
}

BOUNDARY_RANK: dict[str, int] = {
    "anonymous": 0,
    "public": 0,
    "unauthenticated": 0,
    "authenticated_user": 1,
    "privileged_user": 2,
    "internal_network": 2,
    "internal_service": 3,
    "admin_plane": 4,
    "system": 5,
    "host": 5,
}

REQUIRED_TARGET_KEYS = ("repo", "commit", "file", "line_start", "line_end", "symbol")
REQUIRED_EVIDENCE_KEYS = ("summary", "repro_command", "observed_output", "patch_reference")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_primitives(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, list) or not data:
        raise ValueError("Input JSON must be a non-empty array of primitive objects.")

    seen_ids: set[str] = set()
    normalized: list[dict[str, Any]] = []

    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"Primitive at index {idx} must be an object.")

        pid = item.get("id")
        title = item.get("title")
        requires = item.get("requires")
        provides = item.get("provides")
        base_severity = item.get("base_severity")
        node_type = item.get("node_type", "vulnerability")
        target = item.get("target")
        evidence = item.get("evidence")

        if not isinstance(pid, str) or not pid.strip():
            raise ValueError(f"Primitive at index {idx}: 'id' must be a non-empty string.")
        if pid in seen_ids:
            raise ValueError(f"Duplicate primitive id: {pid!r}")
        seen_ids.add(pid)

        if node_type not in ALLOWED_NODE_TYPES:
            raise ValueError(
                f"Primitive {pid}: invalid 'node_type' {node_type!r}; expected one of {ALLOWED_NODE_TYPES}."
            )
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f"Primitive {pid}: 'title' must be a non-empty string.")
        if not isinstance(requires, list) or not all(isinstance(x, str) and x for x in requires):
            raise ValueError(f"Primitive {pid}: 'requires' must be an array of non-empty strings.")
        if not isinstance(provides, list) or not all(isinstance(x, str) and x for x in provides):
            raise ValueError(f"Primitive {pid}: 'provides' must be an array of non-empty strings.")
        if base_severity not in SEVERITY_RANK:
            raise ValueError(
                f"Primitive {pid}: invalid 'base_severity' {base_severity!r}; "
                f"expected one of {SEVERITY_ORDER}."
            )

        if not isinstance(target, dict):
            raise ValueError(f"Primitive {pid}: 'target' must be an object.")
        for key in REQUIRED_TARGET_KEYS:
            if key not in target:
                raise ValueError(f"Primitive {pid}: missing target.{key!r}.")
        line_start = target.get("line_start")
        line_end = target.get("line_end")
        if _is_int(line_start) and _is_int(line_end) and line_end < line_start:
            raise ValueError(f"Primitive {pid}: target.line_end ({line_end}) < line_start ({line_start}).")

        if not isinstance(evidence, dict):
            raise ValueError(f"Primitive {pid}: 'evidence' must be an object.")
        for key in REQUIRED_EVIDENCE_KEYS:
            if key not in evidence:
                raise ValueError(f"Primitive {pid}: missing evidence.{key!r}.")

        boundary_from = item.get("boundary_from") or item.get("trust_boundary_from")
        boundary_to = item.get("boundary_to") or item.get("trust_boundary_to")

        normalized.append(
            {
                "id": pid,
                "title": title,
                "node_type": node_type,
                "requires": list(requires),
                "provides": list(provides),
                "base_severity": base_severity,
                "boundary_from": boundary_from if isinstance(boundary_from, str) else None,
                "boundary_to": boundary_to if isinstance(boundary_to, str) else None,
                "target": {key: target[key] for key in REQUIRED_TARGET_KEYS},
                "evidence": {key: evidence[key] for key in REQUIRED_EVIDENCE_KEYS},
            }
        )

    return normalized


def _load_canonical_tags() -> list[str]:
    if not TAXONOMY_PATH.is_file():
        return []
    tags: list[str] = []
    in_table = False
    for line in TAXONOMY_PATH.read_text(encoding="utf-8").splitlines():
        if line.startswith("## Capability Tags"):
            in_table = True
            continue
        if in_table and line.startswith("## "):
            break
        if in_table:
            match = re.match(r"^\|\s*`([a-z0-9_]+)`\s*\|", line)
            if match:
                tags.append(match.group(1))
    return sorted(dict.fromkeys(tags))


def _check_capability_tags(primitives: list[dict[str, Any]], strict: bool) -> list[str]:
    canonical = _load_canonical_tags()
    if not canonical:
        return []
    canonical_set = set(canonical)
    messages: list[str] = []
    for prim in primitives:
        for field in ("requires", "provides"):
            for tag in prim[field]:
                if tag not in canonical_set:
                    suggestions = difflib.get_close_matches(tag, canonical, n=2, cutoff=0.5)
                    hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
                    messages.append(f"Primitive {prim['id']}.{field}: unknown tag {tag!r}.{hint}")
    return messages


def _build_adjacency(primitives: list[dict[str, Any]]) -> dict[str, list[tuple[str, list[str]]]]:
    adjacency: dict[str, list[tuple[str, list[str]]]] = {p["id"]: [] for p in primitives}
    for src in primitives:
        src_provides = set(src["provides"])
        if not src_provides:
            continue
        for dst in primitives:
            if src["id"] == dst["id"]:
                continue
            matched = sorted(src_provides & set(dst["requires"]))
            if matched:
                adjacency[src["id"]].append((dst["id"], matched))
        adjacency[src["id"]].sort(key=lambda pair: pair[0])
    return adjacency


def _boundary_progression(nodes: list[dict[str, Any]]) -> list[str]:
    progression: list[str] = []
    for node in nodes:
        for key in ("boundary_from", "boundary_to"):
            value = node.get(key)
            if value and (not progression or progression[-1] != value):
                progression.append(value)
    return progression


def _is_boundary_escalation(progression: list[str]) -> bool:
    ranks = [BOUNDARY_RANK[b] for b in progression if b in BOUNDARY_RANK]
    if len(ranks) < 2:
        return False
    return ranks[-1] > ranks[0]


def _evaluate_chain(
    path: list[str],
    edges: list[dict[str, Any]],
    entry_assumptions: list[str],
    by_id: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    nodes = [by_id[nid] for nid in path]
    max_base = max(SEVERITY_RANK[n["base_severity"]] for n in nodes)
    final_caps = sorted(set(nodes[-1]["provides"]) & set(TERMINAL_CAPABILITY_FLOOR))
    progression = _boundary_progression(nodes)
    boundary_escalated = _is_boundary_escalation(progression)

    if not final_caps and not boundary_escalated:
        return None

    escalated_rank = max_base
    if final_caps:
        cap_floor = max(TERMINAL_CAPABILITY_FLOOR[cap] for cap in final_caps)
        escalated_rank = max(escalated_rank, cap_floor)
    if boundary_escalated or (final_caps and len(path) >= 3):
        escalated_rank = max(escalated_rank, min(len(SEVERITY_ORDER) - 1, max_base + 1))

    return {
        "steps": list(path),
        "node_types": {nid: by_id[nid]["node_type"] for nid in path},
        "edges": edges,
        "entry_assumptions": sorted(set(entry_assumptions)),
        "terminal_capabilities": final_caps,
        "boundary_progression": progression,
        "boundary_escalated": boundary_escalated,
        "max_base_severity": SEVERITY_ORDER[max_base],
        "escalated_severity": SEVERITY_ORDER[escalated_rank],
    }


def _is_contiguous_subseq(short: list[str], long: list[str]) -> bool:
    if len(short) >= len(long):
        return False
    span = len(short)
    return any(long[i : i + span] == short for i in range(len(long) - span + 1))


def discover_chains(
    primitives: list[dict[str, Any]],
    max_depth: int = 4,
    strict_and: bool = False,
) -> list[dict[str, Any]]:
    if max_depth < 2:
        raise ValueError("--max-depth must be at least 2.")

    by_id = {p["id"]: p for p in primitives}
    adjacency = _build_adjacency(primitives)
    candidates: list[dict[str, Any]] = []

    def dfs(
        path: list[str],
        edges: list[dict[str, Any]],
        visited: set[str],
        accumulated: set[str],
        assumptions: list[str],
    ) -> None:
        if len(path) >= 2:
            evaluated = _evaluate_chain(path, list(edges), assumptions, by_id)
            if evaluated is not None:
                candidates.append(evaluated)
        if len(path) >= max_depth:
            return

        current = path[-1]
        for nxt, matched_caps in adjacency.get(current, []):
            if nxt in visited:
                continue
            dst = by_id[nxt]
            missing = sorted(req for req in dst["requires"] if req not in accumulated)
            if strict_and and missing:
                continue

            visited.add(nxt)
            path.append(nxt)
            edges.append({"from": current, "to": nxt, "via": matched_caps})
            new_assumptions = assumptions + missing
            dfs(path, edges, visited, accumulated | set(dst["provides"]), new_assumptions)
            edges.pop()
            path.pop()
            visited.remove(nxt)

    for start in sorted(by_id):
        start_node = by_id[start]
        dfs([start], [], {start}, set(start_node["provides"]), [])

    kept: list[dict[str, Any]] = []
    for cand in sorted(candidates, key=lambda c: (-len(c["steps"]), len(c["entry_assumptions"]), c["steps"])):
        if any(_is_contiguous_subseq(cand["steps"], other["steps"]) for other in kept):
            continue
        kept.append(cand)

    kept.sort(
        key=lambda c: (
            -SEVERITY_RANK[c["escalated_severity"]],
            -len(c["steps"]),
            len(c["entry_assumptions"]),
            c["steps"],
        )
    )

    for idx, chain in enumerate(kept, start=1):
        chain["chain_id"] = f"CHAIN-{idx:04d}"

    return kept


def build_findings(
    chains: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    scrubbed: bool = False,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for chain in chains:
        steps = chain["steps"]
        terminal = by_id[steps[-1]]
        caps_label = (
            ", ".join(chain["terminal_capabilities"])
            if chain["terminal_capabilities"]
            else "boundary_escalation"
        )
        edge_desc = "; ".join(
            f"{e['from']} -[{', '.join(e['via'])}]-> {e['to']}" for e in chain["edges"]
        )
        boundary_desc = (
            " -> ".join(chain["boundary_progression"])
            if chain["boundary_progression"]
            else "unspecified"
        )
        assumption_desc = (
            f" Entry assumptions: {', '.join(chain['entry_assumptions'])}."
            if chain["entry_assumptions"]
            else " Entry assumptions: none."
        )
        gadget_ids = [sid for sid in steps if chain["node_types"].get(sid) == "gadget"]
        gadget_desc = f" Gadgets: {', '.join(gadget_ids)}." if gadget_ids else ""
        summary = (
            f"Candidate {len(steps)}-step chain ({' -> '.join(steps)}). "
            f"Edges: {edge_desc}. "
            f"Trust boundary: {boundary_desc}.{gadget_desc}{assumption_desc} "
            "Requires skeptic disproof and per-hop code/runtime proof before upgrading from lead."
        )

        findings.append(
            {
                "schema_version": "0.1.0",
                "id": chain["chain_id"],
                "title": f"Potential chain: {' -> '.join(steps)} ({caps_label})",
                "skill_source": "chain-weaver",
                "category": "exploit-chain",
                "severity": chain["escalated_severity"],
                "confidence": "low",
                "status": "lead",
                "target": {key: terminal["target"][key] for key in REQUIRED_TARGET_KEYS},
                "evidence": {
                    "summary": summary,
                    "repro_command": None,
                    "observed_output": None,
                    "patch_reference": None,
                },
                "chain_links": list(steps),
                "scrubbed": bool(scrubbed),
            }
        )
    return findings


def _mermaid_id(raw_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", raw_id)


def _mermaid_label(text: str) -> str:
    return text.replace('"', "'").replace("\n", " ")


def render_mermaid(chains: list[dict[str, Any]], by_id: dict[str, dict[str, Any]]) -> str:
    lines = ["flowchart LR"]
    if not chains:
        lines.append('    none["No escalated chains discovered"]')
        return "\n".join(lines)

    declared: set[str] = set()
    emitted_edges: set[tuple[str, str, str]] = set()
    for chain in chains:
        for step_id in chain["steps"]:
            if step_id not in declared:
                node = by_id[step_id]
                safe_id = _mermaid_id(step_id)
                tag = "gadget" if node["node_type"] == "gadget" else node["base_severity"]
                label = _mermaid_label(f"{step_id}: {node['title']} ({tag})")
                lines.append(f'    {safe_id}["{label}"]')
                declared.add(step_id)
        for edge in chain["edges"]:
            via = ", ".join(edge["via"])
            key = (edge["from"], edge["to"], via)
            if key not in emitted_edges:
                lines.append(
                    f"    {_mermaid_id(edge['from'])} -->|{_mermaid_label(via)}| {_mermaid_id(edge['to'])}"
                )
                emitted_edges.add(key)

    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Discover cycle-safe multi-step impact chains from normalized primitives."
    )
    parser.add_argument("--input", required=True, help="Path to normalized primitives JSON array.")
    parser.add_argument("--output", help="Path to write discovered chains JSON.")
    parser.add_argument(
        "--emit-findings",
        help="Path to write schema-compliant finding records JSON array.",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=4,
        help="Maximum chain length in hops/nodes (default: 4).",
    )
    parser.add_argument(
        "--strict-and",
        action="store_true",
        help="Reject transitions with unsatisfied extra requires tags.",
    )
    parser.add_argument(
        "--validate-tags",
        action="store_true",
        help="Warn on capability tags not listed in capability-taxonomy.md.",
    )
    parser.add_argument(
        "--strict-tags",
        action="store_true",
        help="Fail with exit 1 on unknown capability tags (prints closest match suggestions).",
    )
    parser.add_argument(
        "--mermaid",
        action="store_true",
        help="Print a Mermaid flowchart LR of discovered chains to stdout.",
    )
    parser.add_argument(
        "--scrubbed",
        action="store_true",
        help="Mark emitted findings scrubbed: true (use only after sanitization).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"ERROR: input file not found: {input_path}", file=sys.stderr)
        return 1

    try:
        raw_data = json.loads(input_path.read_text(encoding="utf-8"))
        primitives = _validate_primitives(raw_data)
        if args.validate_tags or args.strict_tags:
            tag_issues = _check_capability_tags(primitives, strict=bool(args.strict_tags))
            if tag_issues:
                for msg in tag_issues:
                    prefix = "ERROR" if args.strict_tags else "WARN"
                    print(f"{prefix}: {msg}", file=sys.stderr)
                if args.strict_tags:
                    return 1
        chains = discover_chains(
            primitives,
            max_depth=args.max_depth,
            strict_and=bool(args.strict_and),
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    by_id = {p["id"]: p for p in primitives}
    payload = {
        "schema_version": "0.1.0",
        "input_primitives": len(primitives),
        "max_depth": args.max_depth,
        "strict_and": bool(args.strict_and),
        "chain_count": len(chains),
        "chains": chains,
    }

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.emit_findings:
        findings = build_findings(chains, by_id, scrubbed=args.scrubbed)
        findings_path = Path(args.emit_findings)
        findings_path.parent.mkdir(parents=True, exist_ok=True)
        findings_path.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    if args.mermaid:
        print(render_mermaid(chains, by_id))
    elif not args.output and not args.emit_findings:
        print(json.dumps(payload, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

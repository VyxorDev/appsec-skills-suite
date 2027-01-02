#!/usr/bin/env python3
"""Deterministic stage-gate enforcer preventing skipped audit workflow steps."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRUB_SCRIPT = REPO_ROOT / "skills" / "repro-forge" / "scripts" / "scrub.py"
VALIDATE_FINDING = REPO_ROOT / "shared" / "validate_finding.py"


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _fail(stage: str, msg: str, next_cmd: str) -> int:
    print(f"GATE_FAIL [{stage}]: {msg}", file=sys.stderr)
    print(f"NEXT_COMMAND: {next_cmd}", file=sys.stderr)
    return 1


def _pass(stage: str, msg: str) -> int:
    print(f"GATE_PASS [{stage}]: {msg}")
    return 0


def check_prep(audit_dir: Path) -> int:
    required = [
        "hygiene-report.json",
        "scope.json",
        "known-findings.json",
        "audit-plan.json",
    ]
    for name in required:
        p = audit_dir / name
        if not p.is_file():
            if name == "audit-plan.json":
                return _fail(
                    "prep",
                    f"missing {name}",
                    f'python shared/target_profiler.py --repo "{audit_dir}/worktree" --scope "{audit_dir}/scope.json" --out "{audit_dir}/audit-plan.json"',
                )
            return _fail(
                "prep",
                f"missing {name}",
                f'python skills/audit-worktree/scripts/prepare_worktree.py prepare --repo <target_repo> --out "{audit_dir}"',
            )
        try:
            _load_json(p)
        except (OSError, json.JSONDecodeError) as exc:
            return _fail("prep", f"invalid JSON in {name}: {exc}", f"re-run prepare/profile to regenerate {name}")
    return _pass("prep", "all 4 prep artifacts present and valid JSON")


def check_scan(audit_dir: Path) -> int:
    candidates = [audit_dir / "candidates.json"] + sorted(audit_dir.glob("leads-*.json"))
    existing = [p for p in candidates if p.is_file()]
    if not existing:
        return _fail(
            "scan",
            "no candidates.json or leads-*.json found",
            f'python shared/scan_rules.py --repo "{audit_dir}/worktree" --packs auto --plan "{audit_dir}/audit-plan.json" --out "{audit_dir}/candidates.json"',
        )
    for p in existing:
        try:
            _load_json(p)
        except (OSError, json.JSONDecodeError) as exc:
            return _fail("scan", f"invalid JSON in {p.name}: {exc}", f"re-run scanner outputting {p.name}")
    return _pass("scan", f"validated {len(existing)} scan output file(s)")


def check_triage(audit_dir: Path) -> int:
    state_file = audit_dir / "audit-state.json"
    queue_file = audit_dir / "triage-queue.json"
    if not state_file.is_file() or not queue_file.is_file():
        return _fail(
            "triage",
            "missing audit-state.json or triage-queue.json",
            f'python shared/triage_queue.py init --cards "{audit_dir}/triage-cards.json" --state-dir "{audit_dir}"',
        )
    state = _load_json(state_file)
    pending = int(state.get("pending", 1))
    if pending > 0:
        return _fail(
            "triage",
            f"{pending} card(s) still pending in triage queue",
            f'python shared/triage_queue.py next --state-dir "{audit_dir}"',
        )
    queue = _load_json(queue_file)
    for card in queue:
        if not str(card.get("reason") or "").strip():
            return _fail(
                "triage",
                f"card {card.get('card_id')} has empty verdict reason",
                f'python shared/triage_queue.py record --state-dir "{audit_dir}" --card-id {card.get("card_id")} --verdict <VERDICT> --reason "<15+ chars>"',
            )
    return _pass("triage", f"all {len(queue)} card(s) triaged with recorded reasons")


def check_chain(audit_dir: Path) -> int:
    prim_file = audit_dir / "primitives.json"
    chains_file = audit_dir / "chains.json"
    skip_file = audit_dir / "chains-skipped.json"
    prim_count = 0
    if prim_file.is_file():
        data = _load_json(prim_file)
        if isinstance(data, list):
            prim_count = len(data)
            if prim_count == 0:
                return _pass("chain", "0 findings — clean pass (empty primitives.json)")

    if prim_count >= 2:
        if not chains_file.is_file():
            return _fail(
                "chain",
                f"{prim_count} primitives exist but chains.json is missing",
                f'python skills/chain-weaver/scripts/chain_graph.py --input "{prim_file}" --output "{chains_file}" --strict-and',
            )
        _load_json(chains_file)
        return _pass("chain", f"chains.json valid for {prim_count} primitives")

    if chains_file.is_file() or skip_file.is_file():
        return _pass("chain", f"chain stage satisfied ({prim_count} primitive(s))")

    return _fail(
        "chain",
        "fewer than 2 primitives and no chains.json or chains-skipped.json marker found",
        f"create {skip_file.name} or run chain_graph.py",
    )


def check_scrub(audit_dir: Path) -> int:
    scrubbed_files = sorted(
        list(audit_dir.glob("findings-scrubbed*.json")) + list(audit_dir.glob("scrubbed-*.json"))
    )
    if not scrubbed_files:
        return _fail(
            "scrub",
            "no findings-scrubbed*.json or scrubbed-*.json files found",
            f'python skills/repro-forge/scripts/scrub.py --json "{audit_dir}/findings-triaged.json" --output "{audit_dir}/findings-scrubbed.json"',
        )

    for p in scrubbed_files:
        chk = subprocess.run(
            [sys.executable, str(SCRUB_SCRIPT), "--check", "--json", str(p)],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        if chk.returncode != 0:
            return _fail(
                "scrub",
                f"leak check failed on {p.name}: {chk.stdout.strip()}",
                f'python skills/repro-forge/scripts/scrub.py --json "{p}" --in-place',
            )

        data = _load_json(p)
        if isinstance(data, list) and len(data) == 0:
            continue

        val = subprocess.run(
            [sys.executable, str(VALIDATE_FINDING), str(p)],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        if val.returncode != 0:
            return _fail(
                "scrub",
                f"schema validation failed on {p.name}: {val.stdout.strip()}",
                f'python shared/validate_finding.py "{p}"',
            )

        items = [data] if isinstance(data, dict) else data
        if not all(isinstance(item, dict) and item.get("scrubbed") is True for item in items):
            return _fail(
                "scrub",
                f"{p.name} contains record(s) with scrubbed != true",
                f'python skills/repro-forge/scripts/scrub.py --json "{p}" --in-place',
            )

    all_empty = all(
        isinstance(_load_json(p), list) and len(_load_json(p)) == 0 for p in scrubbed_files
    )
    if all_empty:
        return _pass("scrub", "0 findings — clean pass")
    return _pass("scrub", f"{len(scrubbed_files)} scrubbed finding file(s) passed leak + schema checks")


def check_sarif(audit_dir: Path) -> int:
    sarif_files = sorted(audit_dir.glob("*.sarif"))
    if not sarif_files:
        return _fail(
            "sarif",
            "no *.sarif file found",
            f'python shared/export_sarif.py --input "{audit_dir}/findings-scrubbed.json" --output "{audit_dir}/report.sarif"',
        )
    total_results = 0
    for sf in sarif_files:
        data = _load_json(sf)
        if data.get("version") != "2.1.0":
            return _fail("sarif", f"{sf.name} version is {data.get('version')!r}, expected '2.1.0'", "re-run export_sarif.py")
        runs = data.get("runs")
        if not isinstance(runs, list) or not runs or not isinstance(runs[0].get("tool", {}).get("driver", {}).get("rules"), list):
            return _fail("sarif", f"{sf.name} missing runs[0].tool.driver.rules", "re-run export_sarif.py")
        results = runs[0].get("results", [])
        if isinstance(results, list):
            total_results += len(results)
    if total_results == 0:
        return _pass("sarif", f"{len(sarif_files)} valid SARIF 2.1.0 file(s) (0 findings — clean pass)")
    return _pass("sarif", f"{len(sarif_files)} valid SARIF 2.1.0 file(s)")


def check_posture(audit_dir: Path, framework: str = "owasp-agentic-2026") -> int:
    matrix_file = audit_dir / "posture-matrix.json"
    if not matrix_file.is_file():
        return _fail(
            "posture",
            "missing posture-matrix.json",
            f'python shared/map_frameworks.py --repo "{audit_dir}/worktree" --framework {framework} --out-json "{matrix_file}"',
        )
    try:
        matrix = _load_json(matrix_file)
    except (OSError, json.JSONDecodeError) as exc:
        return _fail("posture", f"invalid JSON in posture-matrix.json: {exc}", "re-run map_frameworks.py")

    max_crit = 0
    policy_path = audit_dir / ".appsec.toml"
    if policy_path.is_file():
        try:
            script_dir = str(REPO_ROOT / "shared")
            if script_dir not in sys.path:
                sys.path.insert(0, script_dir)
            from policy_loader import load_policy  # noqa: E402

            max_crit = int(load_policy(policy_path).get("posture", {}).get("max_unmitigated_critical", 0))
        except (ValueError, OSError):
            max_crit = 0

    summary = matrix.get("summary", {}) if isinstance(matrix, dict) else {}
    unmit_crit = int(summary.get("unmitigated_critical", 0))
    if unmit_crit > max_crit:
        return _fail(
            "posture",
            f"{unmit_crit} unmitigated critical finding(s) exceed policy limit {max_crit}",
            f'python shared/map_frameworks.py --repo "{audit_dir}/worktree" --framework {framework} --out-md "{audit_dir}/posture-matrix.md"',
        )
    return _pass(
        "posture",
        f"framework={framework} status={matrix.get('overall_status', 'unknown')} critical={unmit_crit}/{max_crit}",
    )


STAGE_HANDLERS = {
    "prep": check_prep,
    "scan": check_scan,
    "triage": check_triage,
    "chain": check_chain,
    "scrub": check_scrub,
    "sarif": check_sarif,
    "posture": check_posture,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce deterministic audit stage gates.")
    parser.add_argument("--stage", required=True, choices=list(STAGE_HANDLERS))
    parser.add_argument("--dir", required=True, help="Audit session directory.")
    parser.add_argument("--framework", default="owasp-agentic-2026", help="Framework label for --stage posture.")
    args = parser.parse_args(argv)

    audit_dir = Path(args.dir).resolve()
    if not audit_dir.is_dir():
        return _fail(args.stage, f"audit directory not found: {audit_dir}", "create audit dir via audit-worktree")
    if args.stage == "posture":
        return check_posture(audit_dir, framework=args.framework)
    return STAGE_HANDLERS[args.stage](audit_dir)


if __name__ == "__main__":
    raise SystemExit(main())

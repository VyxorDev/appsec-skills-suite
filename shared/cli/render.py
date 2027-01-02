"""Terminal, JSON, Markdown, CSV, and Mermaid rendering commands."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .common import (
    APP_NAME,
    COMMAND_REGISTRY,
    EXIT_CODE_MATRIX,
    VERSION,
    CommandSpec,
    _ensure_shared_on_path,
    _resolve_repo_root,
)


def _cmd_list(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec list", description="List all 29 CLI subcommands.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON.")
    args = parser.parse_args(argv)

    if args.json:
        payload = {
            "name": APP_NAME,
            "version": VERSION,
            "count": len(COMMAND_REGISTRY),
            "commands": [
                {
                    "command": name,
                    "module": spec.module,
                    "category": spec.category,
                    "description": spec.description,
                }
                for name, spec in COMMAND_REGISTRY.items()
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0

    grouped: dict[str, list[tuple[str, CommandSpec]]] = {}
    for name, spec in COMMAND_REGISTRY.items():
        grouped.setdefault(spec.category, []).append((name, spec))

    print(f"{APP_NAME} v{VERSION} ({len(COMMAND_REGISTRY)} modules)")
    for category, items in grouped.items():
        print(f"\n{category}:")
        for name, spec in items:
            print(f"  {name:<18} {spec.module:<26} {spec.description}")
    return 0


def _cmd_exit_codes(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec exit-codes", description="Print standardized exit-code matrix.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)
    if args.json:
        print(json.dumps({"schema_version": "1.0.0", "exit_codes": EXIT_CODE_MATRIX}, indent=2))
        return 0
    for code, desc in EXIT_CODE_MATRIX.items():
        print(f"  {code}: {desc}")
    return 0


def _cmd_explain(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="appsec explain",
        description="Explain a rule ID with regex, CWE, guard, remediation, and repro snippet.",
    )
    parser.add_argument("rule_id", help="Rule ID to inspect (e.g. WEB-CMD-001).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    shared_dir = _ensure_shared_on_path()
    packs_dir = shared_dir / "rule_packs"
    target_id = args.rule_id.strip().upper()
    root = _resolve_repo_root()

    for pf in sorted(packs_dir.glob("*.json")):
        rules = json.loads(pf.read_text(encoding="utf-8"))
        for r in rules:
            if str(r.get("id", "")).upper() != target_id:
                continue
            repro = ""
            fix_dir = root / "evals" / "fixtures" / pf.stem / r["id"]
            if fix_dir.is_dir():
                vfiles = sorted(fix_dir.glob("vulnerable.*"))
                if vfiles:
                    repro = vfiles[0].read_text(encoding="utf-8", errors="replace").strip()
            info = {
                "id": r["id"],
                "pack": pf.stem,
                "title": r.get("title", ""),
                "severity": r.get("default_severity", ""),
                "cwe": r.get("cwe", ""),
                "file_globs": r.get("file_globs", []),
                "pattern": r.get("pattern", ""),
                "exclude_guard": r.get("exclude_guard"),
                "remediation_hint": r.get("remediation_hint", ""),
                "repro_snippet": repro,
            }
            if args.json:
                print(json.dumps(info, indent=2))
            else:
                print(f"{info['id']} [{info['severity'].upper()}] ({info['pack']}, {info['cwe'] or 'no-CWE'})")
                print(f"  Title:       {info['title']}")
                print(f"  Globs:       {', '.join(info['file_globs'])}")
                print(f"  Pattern:     {info['pattern']}")
                print(f"  Guard:       {info['exclude_guard'] or '<none>'}")
                print(f"  Remediation: {info['remediation_hint']}")
                if repro:
                    print("  Repro:\n    " + "\n    ".join(repro.splitlines()[:8]))
            return 0
    print(f"ERROR: rule ID not found: {args.rule_id}", file=sys.stderr)
    return 1


def _cmd_aggregate(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="appsec aggregate",
        description="Merge multiple repo SARIF/posture JSONs into one org-wide leaderboard.",
    )
    parser.add_argument("--inputs", nargs="+", required=True, help="SARIF or posture JSON paths.")
    parser.add_argument("--format", default="md", choices=("md", "csv", "json"), help="Output format (default: md).")
    parser.add_argument("--out", default="", help="Optional output file path.")
    args = parser.parse_args(argv)

    rows: list[dict[str, object]] = []
    for raw_p in args.inputs:
        p = Path(raw_p).resolve()
        if not p.is_file():
            print(f"ERROR: input not found: {p}", file=sys.stderr)
            return 1
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        repo_label = str(data.get("repo") or p.stem)
        if isinstance(data.get("runs"), list):
            errs = warns = notes = 0
            for run in data["runs"]:
                for res in run.get("results", []) or []:
                    lvl = str(res.get("level", "warning")).lower()
                    if lvl == "error":
                        errs += 1
                    elif lvl == "warning":
                        warns += 1
                    else:
                        notes += 1
            total = errs + warns + notes
            score = max(0, 100 - errs * 10 - warns * 3 - notes)
            rows.append({"repo": repo_label, "score": score, "total": total, "error": errs, "warning": warns, "note": notes})
        else:
            score = int(data.get("score") or data.get("posture_score") or 0)
            total = int(data.get("finding_count") or 0)
            rows.append({"repo": repo_label, "score": score, "total": total, "error": 0, "warning": 0, "note": 0})

    rows.sort(key=lambda r: (-int(r["score"]), int(r["total"]), str(r["repo"])))
    avg_score = round(sum(int(r["score"]) for r in rows) / len(rows), 1) if rows else 0.0
    if args.format == "json":
        rendered = json.dumps({"schema_version": "1.0.0", "repo_count": len(rows), "avg_score": avg_score, "leaderboard": rows}, indent=2) + "\n"
    elif args.format == "csv":
        lines = ["repo,score,total,error,warning,note"]
        for r in rows:
            lines.append(f"{r['repo']},{r['score']},{r['total']},{r['error']},{r['warning']},{r['note']}")
        rendered = "\n".join(lines) + "\n"
    else:
        lines = [
            f"## Org Security Leaderboard (avg score: {avg_score}/100)",
            "",
            "| Rank | Repo | Score | Total | Error | Warning | Note |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for idx, r in enumerate(rows, start=1):
            lines.append(f"| {idx} | `{r['repo']}` | {r['score']} | {r['total']} | {r['error']} | {r['warning']} | {r['note']} |")
        rendered = "\n".join(lines) + "\n"

    if args.out:
        out_p = Path(args.out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0


def _cmd_heatmap(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec heatmap", description="Emit Mermaid trust-boundary crossing heatmap.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--out", default="", help="Optional output .mmd/.md file.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    cands, _ = scan_repo(repo, repo.name, _collect_files(repo, None), _load_rule_packs("auto", None), set())
    domains = {
        "sql": "DB", "path": "FS", "cmd": "Shell", "command": "Shell",
        "crypto": "Crypto", "tls": "Network", "ssrf": "Network",
        "llm": "LLM", "prompt": "LLM", "rag": "LLM", "agent": "LLM",
    }
    edges: dict[str, int] = {}
    for c in cands:
        cat = str(c.get("category", "")).lower()
        target = next((dom for k, dom in domains.items() if k in cat), "App")
        edges[target] = edges.get(target, 0) + 1
    lines = ["flowchart LR", '  Untrusted["Untrusted Input"]']
    for dom, cnt in sorted(edges.items()):
        lines.append(f'  Untrusted -->|"{cnt} crossing(s)"| {dom}["{dom}"]')
    if not edges:
        lines.append('  Untrusted -->|"0 crossings"| Clean["Clean"]')
    rendered = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).resolve().write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0


def _cmd_consensus(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec consensus", description="Merge engine outputs and boost confidence when independent engines agree.")
    parser.add_argument("--inputs", nargs="+", required=True, help="Finding JSON files from multiple engines.")
    parser.add_argument("--out", default="", help="Optional output JSON path.")
    args = parser.parse_args(argv)

    buckets: dict[tuple[str, int], dict[str, object]] = {}
    for raw_p in args.inputs:
        data = json.loads(Path(raw_p).resolve().read_text(encoding="utf-8-sig"))
        src = Path(raw_p).stem
        items = data.get("findings", data.get("candidates", data)) if isinstance(data, dict) else data
        for it in items if isinstance(items, list) else []:
            if not isinstance(it, dict):
                continue
            tgt = it.get("target") if isinstance(it.get("target"), dict) else {}
            fp = str(tgt.get("file") or it.get("file") or "").replace("\\", "/")
            ln = int(tgt.get("line_start") or it.get("sink_line") or it.get("line") or 0)
            b = buckets.setdefault((fp, ln), {"file": fp, "line": ln, "engines": set(), "rule_ids": set(), "severity": str(it.get("severity", "medium"))})
            b["engines"].add(str(it.get("skill_source") or src))
            b["rule_ids"].add(str(it.get("rule_id") or it.get("id") or ""))
    out_items = []
    boosted = 0
    for b in sorted(buckets.values(), key=lambda x: (str(x["file"]), int(x["line"]))):
        ecnt = len(b["engines"])
        conf = "high" if ecnt >= 2 else "medium"
        if ecnt >= 2:
            boosted += 1
        out_items.append({"file": b["file"], "line": b["line"], "engine_count": ecnt, "engines": sorted(b["engines"]), "rule_ids": sorted(b["rule_ids"]), "severity": b["severity"], "confidence": conf})
    rep = {"schema_version": "1.0.0", "total": len(out_items), "consensus_boosted": boosted, "findings": out_items}
    if args.out:
        Path(args.out).resolve().write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0


def _cmd_dna(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec dna", description="Emit deterministic zero-config repo security-DNA fingerprint.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--out", default="", help="Optional output JSON path.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    files = _collect_files(repo, None)
    langs: set[str] = set()
    ai_exposed = False
    for f in files:
        fl = f.lower()
        if fl.endswith(".py"):
            langs.add("python")
        elif fl.endswith((".js", ".ts", ".jsx", ".tsx")):
            langs.add("js_ts")
        elif fl.endswith(".go"):
            langs.add("go")
        elif fl.endswith(".rs"):
            langs.add("rust")
        elif fl.endswith(".java"):
            langs.add("java")
        if fl.endswith(("mcp.json", ".mcp.json", "mcp_config.json", "agents.md", "claude.md", ".cursorrules")):
            ai_exposed = True
    cands, _ = scan_repo(repo, repo.name, files, _load_rule_packs("auto", None), set())
    sev_counts: dict[str, int] = {}
    for c in cands:
        sv = str(c.get("severity", "low"))
        sev_counts[sv] = sev_counts.get(sv, 0) + 1
    dna_basis = json.dumps({"langs": sorted(langs), "files": len(files), "ai": ai_exposed, "sevs": sev_counts}, sort_keys=True)
    rep = {
        "schema_version": "1.0.0",
        "repo": repo.name,
        "dna_sha256": hashlib.sha256(dna_basis.encode("utf-8")).hexdigest()[:16],
        "languages": sorted(langs),
        "file_count": len(files),
        "ai_mcp_surface": ai_exposed,
        "finding_count": len(cands),
        "by_severity": sev_counts,
    }
    if args.out:
        Path(args.out).resolve().write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0

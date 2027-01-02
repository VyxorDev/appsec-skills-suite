"""Rule validation, fixture fuzzing, scaffolding, mutation testing, and vector export commands."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import time
from pathlib import Path

from ..common import _ensure_shared_on_path, _resolve_repo_root

_NESTED_QUANT_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]")
_CWE_FMT_RE = re.compile(r"^CWE-\d+$")
_VALID_SEVS = frozenset({"info", "low", "medium", "high", "critical"})
_REDOS_PROBES = ("a" * 24 + "!", " " * 24 + "!", "x" * 24 + "@")


def _cmd_validate_rules(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec validate-rules", description="Validate built-in rule packs and custom .appsec.toml rules.")
    parser.add_argument("--packs-dir", default="", help="Rule packs directory (default: shared/rule_packs).")
    parser.add_argument("--policy", default="", help="Optional .appsec.toml policy file to validate custom rules.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    shared_dir = _ensure_shared_on_path()
    packs_dir = Path(args.packs_dir).resolve() if args.packs_dir else (shared_dir / "rule_packs")
    errors: list[str] = []
    seen_ids: set[str] = set()
    rules_checked = 0

    def _check_rule(r: dict[str, object], src: str) -> None:
        nonlocal rules_checked
        rules_checked += 1
        rid = str(r.get("id") or "").strip()
        if not rid:
            errors.append(f"{src}: missing rule id")
            return
        if rid in seen_ids:
            errors.append(f"{src}: duplicate rule id '{rid}'")
        seen_ids.add(rid)
        for req_key in ("title", "category", "default_severity", "file_globs", "pattern"):
            if not r.get(req_key):
                errors.append(f"{src}:{rid}: missing required field '{req_key}'")
        sev = str(r.get("default_severity") or "").lower()
        if sev and sev not in _VALID_SEVS:
            errors.append(f"{src}:{rid}: invalid severity '{sev}'")
        cwe = str(r.get("cwe") or "").strip()
        if cwe and not _CWE_FMT_RE.match(cwe):
            errors.append(f"{src}:{rid}: invalid CWE format '{cwe}'")
        pat = str(r.get("pattern") or "")
        if pat:
            try:
                comp = re.compile(pat, re.MULTILINE)
                for probe in _REDOS_PROBES:
                    t0 = time.monotonic()
                    comp.search(probe)
                    if (time.monotonic() - t0) > 0.25:
                        errors.append(f"{src}:{rid}: slow regex probe (>0.25s, ReDoS risk)")
                        break
            except re.error as exc:
                errors.append(f"{src}:{rid}: invalid regex: {exc}")
        if _NESTED_QUANT_RE.search(pat) and not rid.startswith("WEB-REDOS"):
            errors.append(f"{src}:{rid}: potential nested quantifier (ReDoS risk) in pattern")
        guard = r.get("exclude_guard")
        if guard:
            try:
                re.compile(str(guard), re.MULTILINE)
            except re.error as exc:
                errors.append(f"{src}:{rid}: invalid exclude_guard regex: {exc}")

    if packs_dir.is_dir():
        for pf in sorted(packs_dir.glob("*.json")):
            try:
                data = json.loads(pf.read_text(encoding="utf-8"))
                if not isinstance(data, list):
                    errors.append(f"{pf.name}: pack must be a JSON array")
                    continue
                for r in data:
                    if isinstance(r, dict):
                        _check_rule(r, pf.name)
            except (OSError, json.JSONDecodeError) as exc:
                errors.append(f"{pf.name}: invalid JSON: {exc}")
    else:
        errors.append(f"packs directory not found: {packs_dir}")

    if args.policy:
        from policy_loader import load_policy  # noqa: E402

        pp = Path(args.policy).resolve()
        try:
            pol = load_policy(pp)
            for cr in pol.get("custom_rules", []):
                _check_rule(cr, pp.name)
        except ValueError as exc:
            errors.append(f"{pp.name}: {exc}")

    report = {"schema_version": "1.0.0", "rules_checked": rules_checked, "error_count": len(errors), "errors": errors, "valid": not errors}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"VALIDATE_RULES: checked={rules_checked} errors={len(errors)} status={'PASS' if not errors else 'FAIL'}")
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
    return 0 if not errors else 2


def _cmd_fuzz_rules(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec fuzz-rules", description="Mutate golden rule fixtures to detect brittle regexes.")
    parser.add_argument("--fixtures-dir", default="", help="Path to evals/fixtures directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from scan_rules import _load_rule_packs, scan_repo  # noqa: E402

    fix_dir = Path(args.fixtures_dir).resolve() if args.fixtures_dir else (_resolve_repo_root() / "evals" / "fixtures")
    if not fix_dir.is_dir():
        print(f"ERROR: fixtures directory not found: {fix_dir}", file=sys.stderr)
        return 1

    mutations = (
        ("crlf", lambda s: s.replace("\r\n", "\n").replace("\n", "\r\n")),
        ("extra_ws", lambda s: re.sub(r"\(\s*", "(  ", s)),
        ("leading_comment", lambda s: "// appsec fuzz header\n" + s if not s.startswith("#") else "# appsec fuzz header\n" + s),
        ("trailing_spaces", lambda s: "\n".join(ln + "   " for ln in s.splitlines()) + "\n"),
    )

    brittle: list[dict[str, str]] = []
    tested = 0
    with tempfile.TemporaryDirectory(prefix="appsec-fuzz-") as tmp:
        tmp_dir = Path(tmp).resolve()
        for pack_dir in sorted(p for p in fix_dir.iterdir() if p.is_dir()):
            pack_name = pack_dir.name
            try:
                rules = _load_rule_packs(pack_name, None)
            except ValueError:
                continue
            for rule_dir in sorted(p for p in pack_dir.iterdir() if p.is_dir()):
                rule_id = rule_dir.name
                vuln_files = sorted(rule_dir.glob("vulnerable.*"))
                if not vuln_files or rule_id in ("AGENT-UNI-001",):
                    continue
                vf = vuln_files[0]
                orig = vf.read_text(encoding="utf-8", errors="replace")
                base_dir = tmp_dir / f"{rule_id}_base"
                base_dir.mkdir(parents=True, exist_ok=True)
                (base_dir / vf.name).write_text(orig, encoding="utf-8")
                base_hits, _ = scan_repo(base_dir, "fuzz", [vf.name], rules, set(), include_tests=True)
                if rule_id not in {h["rule_id"] for h in base_hits}:
                    continue
                for mname, mfn in mutations:
                    tested += 1
                    mut_dir = tmp_dir / f"{rule_id}_{mname}"
                    mut_dir.mkdir(parents=True, exist_ok=True)
                    (mut_dir / vf.name).write_text(mfn(orig), encoding="utf-8")
                    mhits, _ = scan_repo(mut_dir, "fuzz", [vf.name], rules, set(), include_tests=True)
                    if rule_id not in {h["rule_id"] for h in mhits}:
                        brittle.append({"pack": pack_name, "rule_id": rule_id, "mutation": mname, "file": vf.name})

    report = {"schema_version": "1.0.0", "mutations_tested": tested, "brittle_count": len(brittle), "brittle": brittle}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"FUZZ_RULES: mutations={tested} brittle={len(brittle)}")
        for b in brittle[:10]:
            print(f"  [BRITTLE] {b['rule_id']} mutation={b['mutation']} ({b['pack']}/{b['file']})")
    return 0


def _cmd_rule(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: appsec rule new --id RULE-001 --title '...' --severity high --cwe CWE-79 --pattern '...' --ext py --out-dir <dir>")
        return 0
    if argv[0] != "new":
        print(f"ERROR: unknown rule subcommand {argv[0]!r} (expected 'new').", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(prog="appsec rule new", description="Scaffold a rule JSON entry and paired vulnerable/patched regression fixtures.")
    parser.add_argument("--id", required=True, help="Rule ID (e.g. ORG-PY-001).")
    parser.add_argument("--title", required=True, help="Short rule title.")
    parser.add_argument("--category", default="custom-security", help="Rule category.")
    parser.add_argument("--severity", default="medium", choices=("info", "low", "medium", "high", "critical"), help="Default severity.")
    parser.add_argument("--cwe", default="CWE-20", help="CWE identifier (e.g. CWE-79).")
    parser.add_argument("--pattern", required=True, help="Regex pattern.")
    parser.add_argument("--ext", default="py", help="Fixture file extension without dot (default: py).")
    parser.add_argument("--out-dir", required=True, help="Directory to write rule JSON and fixtures.")
    args = parser.parse_args(argv[1:])

    try:
        re.compile(args.pattern)
    except re.error as exc:
        print(f"ERROR: invalid regex pattern: {exc}", file=sys.stderr)
        return 1

    rule_dir = Path(args.out_dir).resolve() / args.id
    rule_dir.mkdir(parents=True, exist_ok=True)
    ext = args.ext.lstrip(".")
    rule_obj = {
        "id": args.id, "title": args.title, "category": args.category,
        "default_severity": args.severity, "file_globs": [f"*.{ext}"],
        "pattern": args.pattern, "exclude_guard": None,
        "capability_provides": [], "capability_requires": [],
        "triage_questions": [f"Is this {args.id} match reachable from untrusted input?"],
        "remediation_hint": f"Remediate {args.title}.", "cwe": args.cwe,
    }
    comment = "//" if ext in ("js", "ts", "go", "rs", "java", "c") else "#"
    (rule_dir / f"{args.id}.json").write_text(json.dumps(rule_obj, indent=2) + "\n", encoding="utf-8")
    (rule_dir / f"vulnerable.{ext}").write_text(f"{comment} TODO: add sample matching /{args.pattern}/\n", encoding="utf-8")
    (rule_dir / f"patched.{ext}").write_text(f"{comment} TODO: add safe remediated sample\n", encoding="utf-8")
    print(f"RULE_SCAFFOLDED: id={args.id} dir={rule_dir}")
    return 0


def _cmd_export_vectors(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec export-vectors", description="Export deterministic rule TP/FP test vectors as portable JSON.")
    parser.add_argument("--out", required=True, help="Output JSON path.")
    args = parser.parse_args(argv)

    shared_dir = _ensure_shared_on_path()
    packs_dir = shared_dir / "rule_packs"
    fix_root = _resolve_repo_root() / "evals" / "fixtures"
    vectors: list[dict[str, object]] = []
    for pf in sorted(packs_dir.glob("*.json")):
        for r in json.loads(pf.read_text(encoding="utf-8")):
            rid = r["id"]
            fdir = fix_root / pf.stem / rid
            tp_text = fp_text = ext = ""
            if fdir.is_dir():
                vfiles = sorted(fdir.glob("vulnerable.*"))
                pfiles = sorted(fdir.glob("patched.*"))
                if vfiles:
                    tp_text = vfiles[0].read_text(encoding="utf-8", errors="replace")
                    ext = vfiles[0].name
                if pfiles:
                    fp_text = pfiles[0].read_text(encoding="utf-8", errors="replace")
            vectors.append({
                "id": rid, "pack": pf.stem, "cwe": r.get("cwe", ""),
                "severity": r.get("default_severity", ""), "pattern": r.get("pattern", ""),
                "exclude_guard": r.get("exclude_guard"), "filename": ext,
                "vulnerable": tp_text, "patched": fp_text,
            })
    payload = {"schema_version": "1.0.0", "vector_count": len(vectors), "vectors": vectors}
    out_p = Path(args.out).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"EXPORTED_VECTORS: count={len(vectors)} out={out_p}")
    return 0


def _cmd_mutate_rules(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec mutate-rules", description="Score rule evasion resistance using synthetic wrapper/split mutations.")
    parser.add_argument("--fixtures-dir", default="", help="Fixtures directory (default: evals/fixtures).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from scan_rules import _load_rule_packs, scan_repo  # noqa: E402

    fix_dir = Path(args.fixtures_dir).resolve() if args.fixtures_dir else (_resolve_repo_root() / "evals" / "fixtures")
    muts = (
        ("tab_indent", lambda s: "\t" + s.replace("\n", "\n\t")),
        ("padded_parens", lambda s: s.replace("(", "( ")),
        ("blank_lines", lambda s: "\n" + s + "\n"),
    )
    caught = total = 0
    weak: list[dict[str, str]] = []
    with tempfile.TemporaryDirectory(prefix="appsec-mut-") as td:
        troot = Path(td).resolve()
        for pdir in sorted(p for p in fix_dir.iterdir() if p.is_dir()):
            try:
                rules = _load_rule_packs(pdir.name, None)
            except ValueError:
                continue
            for rdir in sorted(p for p in pdir.iterdir() if p.is_dir()):
                vfiles = sorted(rdir.glob("vulnerable.*"))
                if not vfiles or rdir.name == "AGENT-UNI-001":
                    continue
                vf = vfiles[0]
                orig = vf.read_text(encoding="utf-8", errors="replace")
                for mname, mfn in muts:
                    total += 1
                    mdir = troot / f"{rdir.name}_{mname}"
                    mdir.mkdir(parents=True, exist_ok=True)
                    (mdir / vf.name).write_text(mfn(orig), encoding="utf-8")
                    hits, _ = scan_repo(mdir, "mut", [vf.name], rules, set(), include_tests=True)
                    if rdir.name in {h["rule_id"] for h in hits}:
                        caught += 1
                    else:
                        weak.append({"rule_id": rdir.name, "mutation": mname})
    res_rate = round((caught / total) * 100.0, 2) if total else 100.0
    rep = {"schema_version": "1.0.0", "mutations": total, "caught": caught, "evasion_resistance_pct": res_rate, "weak": weak}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"MUTATE_RULES: mutations={total} caught={caught} resistance={res_rate}%")
    return 0

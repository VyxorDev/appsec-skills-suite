"""Watch, hotspots, dev-audit, CSP check, diff-risk, stego-scan, and AST clone-scan commands."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from ..common import _ensure_shared_on_path


def _cmd_watch(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec watch", description="Lightweight mtime watcher re-scanning modified files.")
    parser.add_argument("--repo", default=".", help="Target repository directory (default: .).")
    parser.add_argument("--packs", default="auto", help="Comma-separated rule packs or 'auto'.")
    parser.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds (default: 1.0).")
    parser.add_argument("--once", action="store_true", help="Run a single baseline scan cycle and exit.")
    parser.add_argument("--max-cycles", type=int, default=0, help="Stop after N poll cycles (0 = run until Ctrl+C).")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    rules = _load_rule_packs(args.packs, None)

    def _snapshot() -> dict[str, int]:
        snap: dict[str, int] = {}
        for rel in _collect_files(repo, None):
            try:
                snap[rel] = (repo / rel).stat().st_mtime_ns
            except OSError:
                continue
        return snap

    prev = _snapshot()
    cands, _ = scan_repo(repo, repo.name, sorted(prev.keys()), rules, set())
    print(f"WATCH_INIT: files={len(prev)} findings={len(cands)} repo={repo.name}")
    if args.once:
        return 0

    cycles = 0
    try:
        while True:
            time.sleep(max(0.05, args.interval))
            cycles += 1
            cur = _snapshot()
            changed = sorted(rel for rel, mtime in cur.items() if prev.get(rel) != mtime)
            if changed:
                ch_cands, _ = scan_repo(repo, repo.name, changed, rules, set())
                print(f"WATCH_UPDATE: changed={len(changed)} findings={len(ch_cands)} files={','.join(changed[:5])}")
                for c in ch_cands[:10]:
                    print(f"  [{c['severity'].upper()}] {c['rule_id']} {c['file']}:{c['line_start']}")
            prev = cur
            if args.max_cycles > 0 and cycles >= args.max_cycles:
                break
    except KeyboardInterrupt:
        print("WATCH_STOPPED")
    return 0


def _cmd_dev_audit(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec dev-audit", description="Audit .git/hooks, .envrc, .npmrc, and pip.conf for local hardening issues.")
    parser.add_argument("--repo", default=".", help="Target repository directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    findings: list[dict[str, object]] = []
    hooks_dir = repo / ".git" / "hooks"
    if hooks_dir.is_dir():
        for hf in sorted(hooks_dir.iterdir()):
            if hf.is_file() and not hf.name.endswith(".sample"):
                txt = hf.read_text(encoding="utf-8", errors="replace")
                if re.search(r"(?i)(?:curl|wget|powershell|eval\s+|base64)", txt):
                    findings.append({"rule_id": "DEV-HOOK-001", "severity": "high", "file": f".git/hooks/{hf.name}", "title": f"Suspicious auto-exec command in git hook: {hf.name}"})
    envrc = repo / ".envrc"
    if envrc.is_file():
        txt = envrc.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?i)(?:curl|wget|eval\s+|API_KEY=|SECRET=|TOKEN=)", txt):
            findings.append({"rule_id": "DEV-ENVRC-001", "severity": "high", "file": ".envrc", "title": "Potential leaked secret or remote exec in direnv .envrc"})
    npmrc = repo / ".npmrc"
    if npmrc.is_file():
        txt = npmrc.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?i)registry\s*=\s*http://", txt):
            findings.append({"rule_id": "DEV-NPMRC-001", "severity": "high", "file": ".npmrc", "title": "Insecure plaintext http:// npm registry configured in .npmrc"})
        if re.search(r"_authToken\s*=\s*[^\s$]+", txt):
            findings.append({"rule_id": "DEV-NPMRC-002", "severity": "critical", "file": ".npmrc", "title": "Hardcoded _authToken in .npmrc"})
    pipconf = repo / "pip.conf"
    if pipconf.is_file():
        txt = pipconf.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(?i)(?:index-url\s*=\s*http://|trusted-host\s*=)", txt):
            findings.append({"rule_id": "DEV-PIP-001", "severity": "high", "file": "pip.conf", "title": "Insecure http:// index-url or trusted-host bypass in pip.conf"})
    rep = {"schema_version": "1.0.0", "finding_count": len(findings), "findings": findings}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"DEV_AUDIT: findings={len(findings)}")
        for f in findings:
            print(f"  [{str(f['severity']).upper()}] {f['rule_id']} {f['file']}: {f['title']}")
    return 0


def _cmd_hotspots(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec hotspots", description="Rank top-5 riskiest files by git code churn x finding count.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--top", type=int, default=5, help="Number of hotspot files to return (default: 5).")
    parser.add_argument("--max-commits", type=int, default=100, help="Commits inspected for churn (default: 100).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1
    _ensure_shared_on_path()
    from scan_rules import _collect_files, _load_rule_packs, scan_repo  # noqa: E402

    churn: dict[str, int] = {}
    if (repo / ".git").exists():
        proc = subprocess.run(
            ["git", "log", f"-n{max(1, args.max_commits)}", "--name-only", "--pretty=format:"],
            cwd=repo, shell=False, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
        )
        if proc.returncode == 0:
            for ln in proc.stdout.splitlines():
                p = ln.strip().replace("\\", "/")
                if p:
                    churn[p] = churn.get(p, 0) + 1

    cands, _ = scan_repo(repo, repo.name, _collect_files(repo, None), _load_rule_packs("auto", None), set())
    finding_counts: dict[str, int] = {}
    for c in cands:
        fp = str(c["file"]).replace("\\", "/")
        finding_counts[fp] = finding_counts.get(fp, 0) + 1

    rows = [
        {"file": fp, "findings": fcnt, "churn_commits": churn.get(fp, 0), "hotspot_score": fcnt * max(1, churn.get(fp, 0))}
        for fp, fcnt in finding_counts.items()
    ]
    rows.sort(key=lambda r: (-int(r["hotspot_score"]), -int(r["findings"]), str(r["file"])))
    top_rows = rows[: max(1, args.top)]
    if args.json:
        print(json.dumps({"schema_version": "1.0.0", "hotspots": top_rows}, indent=2))
    else:
        print(f"HOTSPOTS: top={len(top_rows)} repo={repo.name}")
        for r in top_rows:
            print(f"  score={r['hotspot_score']:>4}  findings={r['findings']:>2}  churn={r['churn_commits']:>3}  {r['file']}")
    return 0


def _cmd_check_csp(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec check-csp", description="Offline Content-Security-Policy evaluator.")
    parser.add_argument("--policy", default="", help="Raw CSP header value string.")
    parser.add_argument("--file", default="", help="HTML/config file to extract CSP from.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    policies: list[str] = []
    if args.policy:
        policies.append(args.policy.strip())
    elif args.file:
        fp = Path(args.file).resolve()
        if not fp.is_file():
            print(f"ERROR: file not found: {fp}", file=sys.stderr)
            return 1
        txt = fp.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'(?i)(?:content-security-policy["\']?\s*[:=]\s*["\']([^"\']+)["\']|http-equiv=["\']Content-Security-Policy["\'][^>]*content=["\']([^"\']+)["\'])', txt):
            policies.append((m.group(1) or m.group(2) or "").strip())
    else:
        print("ERROR: supply --policy '...' or --file <path>.", file=sys.stderr)
        return 1

    issues: list[dict[str, str]] = []
    for csp in policies:
        dirs: dict[str, str] = {}
        for part in csp.split(";"):
            toks = part.strip().split()
            if toks:
                dirs[toks[0].lower()] = " ".join(toks[1:]).lower()
        for dname, val in dirs.items():
            if "'unsafe-inline'" in val:
                issues.append({"rule_id": "CSP-UNSAFE-INLINE-001", "severity": "high", "directive": dname, "detail": f"Directive '{dname}' allows 'unsafe-inline'"})
            if "'unsafe-eval'" in val:
                issues.append({"rule_id": "CSP-UNSAFE-EVAL-001", "severity": "high", "directive": dname, "detail": f"Directive '{dname}' allows 'unsafe-eval'"})
        if "default-src" not in dirs or "*" in dirs.get("default-src", "").split():
            issues.append({"rule_id": "CSP-DEFAULT-WILDCARD-001", "severity": "high", "directive": "default-src", "detail": "Missing or wildcard '*' default-src"})
        if "frame-ancestors" not in dirs:
            issues.append({"rule_id": "CSP-FRAME-ANCESTORS-001", "severity": "medium", "directive": "frame-ancestors", "detail": "Missing frame-ancestors clickjacking protection"})
        if dirs.get("object-src", "") != "'none'":
            issues.append({"rule_id": "CSP-OBJECT-SRC-001", "severity": "low", "directive": "object-src", "detail": "Recommended object-src 'none'"})

    rep = {"schema_version": "1.0.0", "policies_checked": len(policies), "issue_count": len(issues), "issues": issues}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"CHECK_CSP: policies={len(policies)} issues={len(issues)}")
        for i in issues:
            print(f"  [{i['severity'].upper()}] {i['rule_id']} ({i['directive']}): {i['detail']}")
    return 2 if any(i["severity"] == "high" for i in issues) else 0


def _cmd_diff_risk(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec diff-risk", description="Score a git diff by security blast radius instead of raw line count.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--ref", default="HEAD~1", help="Git ref to diff against (default: HEAD~1).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    proc = subprocess.run(["git", "diff", args.ref, "--no-color", "-U0"], cwd=repo, shell=False, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False)
    if proc.returncode != 0:
        print(f"ERROR: git diff failed: {proc.stderr.strip()}", file=sys.stderr)
        return 1
    score = 0
    reasons: list[str] = []
    cur_file = ""
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            low = cur_file.lower()
            if any(k in low for k in ("auth", "login", "jwt", "session", "oauth")):
                score += 25
                reasons.append(f"auth-surface:{cur_file}")
            elif any(k in low for k in ("crypto", "tls", "cert", "secret")):
                score += 25
                reasons.append(f"crypto-surface:{cur_file}")
            elif ".github/workflows/" in low:
                score += 20
                reasons.append(f"ci-workflow:{cur_file}")
        elif line.startswith("-") and not line.startswith("---"):
            if re.search(r"\b(?:require_auth|verify_signature|hmac\.compare_digest|is_relative_to|secure_filename|csrf)\b", line):
                score += 30
                reasons.append(f"removed-guard:{cur_file}")
        elif line.startswith("+") and not line.startswith("+++"):
            if re.search(r"\b(?:pickle\.loads|yaml\.load|eval\(|exec\(|shell=True)\b", line):
                score += 25
                reasons.append(f"added-dangerous-sink:{cur_file}")
    score = min(100, score)
    level = "critical" if score >= 75 else ("high" if score >= 50 else ("medium" if score >= 25 else "low"))
    rep = {"schema_version": "1.0.0", "ref": args.ref, "risk_score": score, "risk_level": level, "signals": sorted(set(reasons))}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"DIFF_RISK: score={score}/100 level={level} signals={len(rep['signals'])}")
    return 0


def _cmd_stego_scan(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec stego-scan", description="Detect suspicious high-entropy encoded blobs in non-secret assets.")
    parser.add_argument("--repo", default=".", help="Repository directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    blob_re = re.compile(r"[A-Za-z0-9+/=]{64,}")
    hits: list[dict[str, object]] = []
    exts = {".md", ".svg", ".txt", ".rst"}

    def _ent(s: str) -> float:
        c = Counter(s)
        n = len(s)
        return -sum((v / n) * math.log2(v / n) for v in c.values()) if n else 0.0

    for dp, dns, fns in os.walk(repo, followlinks=False):
        dns[:] = sorted(d for d in dns if d not in {".git", "node_modules", "__pycache__", ".appsec-cache"})
        for fn in sorted(fns):
            full = Path(dp) / fn
            ext = full.suffix.lower()
            rel = full.relative_to(repo).as_posix()
            if ext in exts:
                txt = full.read_text(encoding="utf-8", errors="replace")
                for m in blob_re.finditer(txt):
                    s = m.group(0)
                    h = _ent(s)
                    if h >= 4.8:
                        hits.append({"rule_id": "FOR-STEGO-001", "file": rel, "entropy": round(h, 2), "length": len(s), "title": f"High-entropy blob ({len(s)} chars, H={h:.2f}) in non-secret asset"})
            elif ext == ".png":
                raw = full.read_bytes()
                marker = raw.find(b"IEND")
                if marker != -1 and len(raw) - (marker + 8) > 32:
                    hits.append({"rule_id": "FOR-STEGO-002", "file": rel, "trailing_bytes": len(raw) - (marker + 8), "title": "Unexpected trailing payload bytes after PNG IEND chunk"})
    rep = {"schema_version": "1.0.0", "finding_count": len(hits), "findings": hits}
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"STEGO_SCAN: findings={len(hits)}")
    return 0


def _cmd_clone_scan(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="appsec clone-scan", description="Hash normalized AST function shapes for vendored-clone matching.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    _ensure_shared_on_path()
    from check_deps import hash_ast_shapes  # noqa: E402

    shapes = hash_ast_shapes(Path(args.repo).resolve())
    by_hash: dict[str, list[dict[str, object]]] = {}
    for s in shapes:
        by_hash.setdefault(s["shape_hash"], []).append(s)
    clones = {h: items for h, items in by_hash.items() if len(items) >= 2}
    print(json.dumps({"schema_version": "1.0.0", "functions_hashed": len(shapes), "clone_groups": len(clones), "clones": clones}, indent=2))
    return 0

#!/usr/bin/env python3
"""Zero-dependency 3-layer context-aware secrets + Shannon entropy scanner with strict redaction."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"})
EXCLUDED_FILES = frozenset({"SHA256SUMS", "scan_secrets.py", "scrub.py"})

PROVIDER_SIGNATURES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("aws-access-key", "critical", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github-classic-pat", "high", re.compile(r"\b(ghp_[A-Za-z0-9]{36})\b")),
    ("github-fine-pat", "high", re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,})\b")),
    ("github-oauth", "high", re.compile(r"\b(gho_[A-Za-z0-9]{36})\b")),
    ("anthropic-key", "critical", re.compile(r"\b(sk-ant-api03-[A-Za-z0-9\-_]{20,})\b")),
    ("openai-key", "critical", re.compile(r"\b(sk-proj-[A-Za-z0-9\-_]{20,})\b")),
    ("google-api-key", "high", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("slack-token", "high", re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b")),
    ("stripe-live-key", "critical", re.compile(r"\b(sk_live_[0-9A-Za-z]{24,})\b")),
    ("pem-private-key", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
)

ASSIGN_LITERAL_RE = re.compile(
    r"""(?i)\b[A-Za-z0-9_]*(?:api_?key|secret|token|password|passwd|private_?key|access_?key|client_?secret)\b\s*[:=]\s*["']([^"'\r\n]{20,})["']"""
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
HEX_HASH_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.IGNORECASE)
HEX_ONLY_RE = re.compile(r"^[0-9a-f]+$", re.IGNORECASE)
PLACEHOLDER_TOKENS = ("EXAMPLE", "DUMMY", "YOUR_API_KEY", "REPLACE_ME", "CHANGEME", "PLACEHOLDER", "XXXX", "000000", "TEST_KEY")
IGNORE_RE = re.compile(r"appsec-ignore\s*:\s*([A-Za-z0-9_.,\-\s]+)", re.IGNORECASE)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret(value: str) -> str:
    if value.startswith("-----BEGIN "):
        return "-----BEGIN **** PRIVATE KEY-----"
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def _is_noise(val: str) -> bool:
    upper = val.upper()
    if any(tok in upper for tok in PLACEHOLDER_TOKENS):
        return True
    if val.lower().startswith(("http://", "https://", "sha256-", "arn:")):
        return True
    if UUID_RE.match(val) or HEX_HASH_RE.match(val):
        return True
    return False


def _is_ignored(lines: list[str], line_no: int, rule_id: str) -> bool:
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            m = IGNORE_RE.search(lines[idx])
            if m:
                ids = {t.strip().upper() for t in m.group(1).split(",") if t.strip()}
                if "ALL" in ids or rule_id.upper() in ids:
                    return True
    return False


def _scan_lines(lines: list[str], rel: str, start_line_offset: int = 0) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        line_no = start_line_offset + idx + 1
        # Layer 1: provider signatures
        matched_sig = False
        for sig_name, sev, regex in PROVIDER_SIGNATURES:
            m = regex.search(line)
            if not m:
                continue
            raw_val = m.group(1)
            if sig_name != "pem-private-key" and _is_noise(raw_val):
                continue
            if _is_ignored(lines, idx + 1, "SEC-KEY-001"):
                continue
            matched_sig = True
            findings.append(
                {
                    "rule_id": "SEC-KEY-001",
                    "severity": sev,
                    "cwe": "CWE-798",
                    "provider": sig_name,
                    "file": rel,
                    "line": line_no,
                    "redacted": redact_secret(raw_val),
                    "title": f"Potential hardcoded credential ({sig_name}): {redact_secret(raw_val)}",
                }
            )
            break
        if matched_sig:
            continue

        # Layer 2: context-gated Shannon entropy
        am = ASSIGN_LITERAL_RE.search(line)
        if am:
            val = am.group(1).strip()
            if _is_noise(val) or _is_ignored(lines, idx + 1, "SEC-ENT-001"):
                continue
            ent = _shannon_entropy(val)
            threshold = 4.3 if HEX_ONLY_RE.match(val) else 4.5
            if ent >= threshold:
                findings.append(
                    {
                        "rule_id": "SEC-ENT-001",
                        "severity": "medium",
                        "cwe": "CWE-798",
                        "entropy": round(ent, 2),
                        "file": rel,
                        "line": line_no,
                        "redacted": redact_secret(val),
                        "title": f"High-entropy secret literal (H={ent:.2f}): {redact_secret(val)}",
                    }
                )
    return findings


def _scan_staged(repo: Path) -> tuple[list[dict[str, Any]], int]:
    proc = subprocess.run(
        ["git", "diff", "--cached", "-U0", "--no-color"],
        cwd=repo,
        shell=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError((proc.stderr or proc.stdout or "git diff --cached failed").strip())

    findings: list[dict[str, Any]] = []
    cur_file: str | None = None
    cur_line = 1
    files_seen: set[str] = set()
    for line in proc.stdout.splitlines():
        if line.startswith("+++ "):
            raw = line[4:].strip()
            if raw == "/dev/null":
                cur_file = None
            else:
                if raw.startswith("b/"):
                    raw = raw[2:]
                cur_file = raw.strip('"').replace("\\", "/")
                while cur_file.startswith("./"):
                    cur_file = cur_file[2:]
                files_seen.add(cur_file)
        elif line.startswith("@@ ") and cur_file is not None:
            hm = re.search(r"\+(\d+)", line)
            cur_line = int(hm.group(1)) if hm else 1
        elif line.startswith("+") and not line.startswith("+++") and cur_file is not None:
            if cur_file.rsplit("/", 1)[-1] not in EXCLUDED_FILES:
                findings.extend(_scan_lines([line[1:]], cur_file, start_line_offset=cur_line - 1))
            cur_line += 1
    return findings, len(files_seen)


def scan_git_history(repo: Path, max_commits: int = 50) -> tuple[list[dict[str, Any]], int]:
    """Scan commit diffs (not just HEAD) for leaked credentials removed in later commits."""
    proc = subprocess.run(
        ["git", "log", "-p", "-U0", "--no-color", "-n", str(max(1, max_commits))],
        cwd=repo,
        shell=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError((proc.stderr or proc.stdout or "git log failed").strip())

    findings: list[dict[str, Any]] = []
    cur_commit = ""
    cur_file: str | None = None
    cur_line = 1
    commits_seen: set[str] = set()
    seen_hits: set[tuple[str, str, str]] = set()
    for line in proc.stdout.splitlines():
        if line.startswith("commit ") and len(line) >= 14:
            cur_commit = line.split()[1][:12]
            commits_seen.add(cur_commit)
            cur_file = None
        elif line.startswith("+++ "):
            raw = line[4:].strip()
            if raw == "/dev/null":
                cur_file = None
            else:
                if raw.startswith("b/"):
                    raw = raw[2:]
                cur_file = raw.strip('"').replace("\\", "/").lstrip("./")
        elif line.startswith("@@ ") and cur_file is not None:
            hm = re.search(r"\+(\d+)", line)
            cur_line = int(hm.group(1)) if hm else 1
        elif line.startswith("+") and not line.startswith("+++") and cur_file is not None:
            if cur_file.rsplit("/", 1)[-1] not in EXCLUDED_FILES:
                hits = _scan_lines([line[1:]], cur_file, start_line_offset=cur_line - 1)
                for h in hits:
                    key = (cur_file, h["rule_id"], h["redacted"])
                    if key in seen_hits:
                        continue
                    seen_hits.add(key)
                    h["commit"] = cur_commit
                    h["title"] = f"[history:{cur_commit}] {h['title']}"
                    findings.append(h)
            cur_line += 1
    return findings, len(commits_seen)


def check_secret_rotation_age(repo: Path, max_age_days: int = 90) -> list[dict[str, Any]]:
    """Cross-check .env.example/config keys against git log to flag stale rotation ages."""
    import time as _time

    now_ts = int(_time.time())
    findings: list[dict[str, Any]] = []
    targets = [p for p in (repo / ".env.example", repo / ".env.template", repo / ".env.sample") if p.is_file()]
    for env_file in targets:
        rel = env_file.relative_to(repo).as_posix()
        for idx, raw in enumerate(env_file.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            m = re.match(r"^\s*([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)[A-Z0-9_]*)\s*=", raw)
            if not m:
                continue
            key_name = m.group(1)
            proc = subprocess.run(
                ["git", "log", "-1", "--format=%ct", "-S", key_name, "--", rel],
                cwd=repo,
                shell=False,
                text=True,
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip().isdigit():
                last_ts = int(proc.stdout.strip())
                age_days = max(0, (now_ts - last_ts) // 86400)
                if age_days > max_age_days:
                    findings.append({
                        "rule_id": "SEC-ROTATE-001",
                        "severity": "medium",
                        "cwe": "CWE-798",
                        "file": rel,
                        "line": idx,
                        "age_days": age_days,
                        "title": f"Secret key '{key_name}' in {rel} has not rotated in {age_days} days (max={max_age_days})",
                    })
    return findings


def scan_repo_secrets(repo: Path, include_tests: bool = False) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    files_scanned = 0
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            if fname in EXCLUDED_FILES:
                continue
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            try:
                with full.open("rb") as fh:
                    if b"\x00" in fh.read(4096):
                        continue
            except OSError:
                continue
            rel = full.relative_to(repo).as_posix()
            files_scanned += 1
            text = full.read_text(encoding="utf-8", errors="replace")
            findings.extend(_scan_lines(text.splitlines(), rel))
    return findings, files_scanned


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Context-aware secrets & Shannon entropy scanner with strict redaction.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--staged", action="store_true", help="Scan only staged git diff (--cached) added lines.")
    parser.add_argument("--history", action="store_true", help="Scan git commit history diffs for previously leaked credentials.")
    parser.add_argument("--max-commits", type=int, default=50, help="Max commits to inspect with --history (default: 50).")
    parser.add_argument("--max-secret-age", type=int, default=0, help="Flag secret keys in .env.example unchanged in git for >N days.")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/ and tests/ directories.")
    parser.add_argument("--out", help="Optional output JSON report path.")
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds this severity (default: none).",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    try:
        if args.history:
            findings, files_scanned = scan_git_history(repo, max_commits=int(args.max_commits))
        elif args.staged:
            findings, files_scanned = _scan_staged(repo)
        else:
            findings, files_scanned = scan_repo_secrets(repo, include_tests=bool(args.include_tests))
        if int(args.max_secret_age) > 0:
            findings.extend(check_secret_rotation_age(repo, max_age_days=int(args.max_secret_age)))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"SECRETS: files={files_scanned} findings={len(findings)}")
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

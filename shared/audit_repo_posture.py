#!/usr/bin/env python3
"""Offline OpenSSF Scorecard-inspired repository security posture & governance auditor."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures"})
STEERING_FILES = (".cursorrules", "CLAUDE.md", "AGENTS.md", "SKILL.md")
SENSITIVE_FILES = frozenset({".env", ".env.local", ".env.production"})
SENSITIVE_EXTS = frozenset({".pem", ".key", ".p12", ".pfx"})
SHA_ACTION_RE = re.compile(r"uses\s*:\s*[^@\s]+@([0-9a-f]{40})\b")
ANY_ACTION_RE = re.compile(r"uses\s*:\s*([^@\s]+@[^\s#]+)")


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def audit_posture(repo: Path) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    score = 100

    def _add(check_id: str, passed: bool, penalty: int, detail: str) -> None:
        nonlocal score
        if not passed:
            score = max(0, score - penalty)
        checks.append({"id": check_id, "passed": passed, "penalty": 0 if passed else penalty, "detail": detail})

    # 1. POSTURE-SEC-001: SECURITY.md
    sec_md = repo / "SECURITY.md"
    sec_ok = sec_md.is_file() and len(sec_md.read_text(encoding="utf-8", errors="replace").strip()) >= 40
    _add("POSTURE-SEC-001", sec_ok, 15, "SECURITY.md present with disclosure guidance." if sec_ok else "Missing root SECURITY.md with reporting guidance.")

    # 2. POSTURE-LIC-001: LICENSE
    lic_ok = any((repo / name).is_file() for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"))
    _add("POSTURE-LIC-001", lic_ok, 15, "Root LICENSE file present." if lic_ok else "Missing root LICENSE file.")

    # 3. POSTURE-OWN-001: CODEOWNERS protecting .github/ and steering files
    has_steering = any((repo / f).exists() for f in STEERING_FILES) or (repo / "skills").is_dir()
    codeowners = next((p for p in (repo / "CODEOWNERS", repo / ".github" / "CODEOWNERS") if p.is_file()), None)
    if codeowners is None:
        _add("POSTURE-OWN-001", False, 15, "Missing CODEOWNERS file protecting CI/steering paths.")
    else:
        co_text = codeowners.read_text(encoding="utf-8", errors="replace")
        protects_gh = ".github" in co_text
        protects_ai = (not has_steering) or any(tok in co_text for tok in (".cursorrules", "CLAUDE.md", "AGENTS.md", "SKILL.md", "skills/"))
        _add("POSTURE-OWN-001", protects_gh and protects_ai, 10, "CODEOWNERS protects .github/ and AI steering files." if (protects_gh and protects_ai) else "CODEOWNERS does not cover .github/ and/or AI steering files.")

    # 4. POSTURE-LOCK-001: Manifests paired with lockfiles
    lock_issues: list[str] = []
    if (repo / "package.json").is_file() and not any((repo / lf).is_file() for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")):
        lock_issues.append("package.json missing lockfile")
    if (repo / "pyproject.toml").is_file() and not any((repo / lf).is_file() for lf in ("uv.lock", "poetry.lock", "pdm.lock")):
        requires_lock = True
        try:
            pyproj = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8-sig"))
            deps = pyproj.get("project", {}).get("dependencies")
            if deps is None or (isinstance(deps, list) and len(deps) == 0):
                requires_lock = False
        except (OSError, tomllib.TOMLDecodeError):
            requires_lock = True
        if requires_lock:
            lock_issues.append("pyproject.toml missing lockfile")
    if (repo / "Cargo.toml").is_file() and not (repo / "Cargo.lock").is_file():
        lock_issues.append("Cargo.toml missing Cargo.lock")
    _add("POSTURE-LOCK-001", len(lock_issues) == 0, 15, "All detected manifests have lockfiles." if not lock_issues else "; ".join(lock_issues))

    # 5. POSTURE-ENV-001: Committed secret/key files or large binaries (>1 MB)
    bad_files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            rel = full.relative_to(repo).as_posix()
            if rel.lower().startswith("evals/fixtures/"):
                continue
            low = fname.lower()
            if low in SENSITIVE_FILES or full.suffix.lower() in SENSITIVE_EXTS:
                bad_files.append(f"sensitive:{rel}")
            else:
                try:
                    if full.stat().st_size > 1_048_576:
                        bad_files.append(f"large_blob:{rel}")
                except OSError:
                    pass
    _add("POSTURE-ENV-001", len(bad_files) == 0, 20, "No committed .env/key files or >1MB blobs." if not bad_files else f"Found: {', '.join(bad_files[:5])}")

    # 6. POSTURE-CI-001: Workflows declare permissions: and SHA-pinned actions
    wf_dir = repo / ".github" / "workflows"
    ci_issues: list[str] = []
    if wf_dir.is_dir():
        for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
            text = wf.read_text(encoding="utf-8", errors="replace")
            if not re.search(r"^\s*permissions\s*:", text, re.MULTILINE):
                ci_issues.append(f"{wf.name}: missing permissions:")
            for m in ANY_ACTION_RE.finditer(text):
                ref = m.group(1)
                if not ref.startswith("./") and not SHA_ACTION_RE.search(f"uses: {ref}"):
                    ci_issues.append(f"{wf.name}: unpinned action {ref}")
    _add("POSTURE-CI-001", len(ci_issues) == 0, 20, "Workflows declare permissions and pin actions." if not ci_issues else "; ".join(ci_issues[:5]))

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "score": score,
        "max_score": 100,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Offline repository security posture and governance auditor.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", help="Optional output JSON report path.")
    parser.add_argument("--min-score", type=int, default=0, help="Exit 2 if score < min-score (default: 0).")
    parser.add_argument(
        "--framework",
        default="none",
        choices=("none", "owasp-agentic-2026", "nist-ai-ssdf", "all"),
        help="Optional agentic/AI SSDF posture matrix enrichment.",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    report = audit_posture(repo)
    if args.framework != "none":
        script_dir = str(Path(__file__).resolve().parent)
        if script_dir not in sys.path:
            sys.path.insert(0, script_dir)
        from map_frameworks import build_repo_posture_matrix  # noqa: E402

        fw_posture, _ = build_repo_posture_matrix(repo, framework=args.framework)
        report["agentic_posture"] = {k: v for k, v in fw_posture.items() if k != "findings"}
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    passed = sum(1 for c in report["checks"] if c["passed"])
    print(f"POSTURE: score={report['score']}/100 checks_passed={passed}/{len(report['checks'])}")
    if report["score"] < args.min_score:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

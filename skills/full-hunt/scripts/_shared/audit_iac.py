#!/usr/bin/env python3
"""Zero-dependency Dockerfile, Docker Compose, Kubernetes, and Terraform IaC auditor."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"})

DOCKER_SECRET_RE = re.compile(
    r"^\s*(?:ENV|ARG)\s+(?:[A-Z0-9_]*?(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*[=\s]+\s*[\"']?([^\s\"'#]+)",
    re.IGNORECASE,
)

DANGEROUS_PORTS = frozenset({"22", "3389", "3306", "5432", "27017", "6379"})


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _audit_dockerfile(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fm = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?([^\s]+)", stripped)
        if fm:
            image = fm.group(1)
            if image.lower() != "scratch" and "@sha256:" not in image.lower():
                if image.lower().endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
                    findings.append(
                        {"rule_id": "IAC-DOCK-LATEST-001", "severity": "medium", "file": rel, "line": idx, "title": f"Unpinned or :latest base image: {image}"}
                    )
        sm = DOCKER_SECRET_RE.match(stripped)
        if sm and not sm.group(1).startswith(("$", "${")):
            findings.append(
                {"rule_id": "IAC-DOCK-SECRET-001", "severity": "high", "file": rel, "line": idx, "title": "Hardcoded secret literal in Dockerfile ENV/ARG"}
            )
        if re.match(r"(?i)^ADD\s+https?://", stripped):
            findings.append(
                {"rule_id": "IAC-DOCK-ADD-001", "severity": "medium", "file": rel, "line": idx, "title": "Remote ADD URL used instead of checksum-verified download"}
            )
    return findings


def _audit_k8s_or_compose(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    is_k8s = "apiVersion:" in text and "kind:" in text
    has_sec_ctx = "securityContext:" in text
    has_ro_fs = bool(re.search(r"readOnlyRootFilesystem\s*:\s*true", text))
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.search(r"(?:privileged\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|/var/run/docker\.sock)", stripped):
            findings.append(
                {"rule_id": "IAC-K8S-PRIV-001", "severity": "critical", "file": rel, "line": idx, "title": f"Privileged container/host escape setting: {stripped}"}
            )
        if re.search(r"(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)", stripped):
            findings.append(
                {"rule_id": "IAC-K8S-ROOT-001", "severity": "high", "file": rel, "line": idx, "title": f"Container configured to run as root: {stripped}"}
            )
        if re.search(r"\b(?:SYS_ADMIN|NET_ADMIN)\b|^-\s*ALL\b", stripped):
            findings.append(
                {"rule_id": "IAC-K8S-CAP-001", "severity": "high", "file": rel, "line": idx, "title": f"Dangerous Linux capability added: {stripped}"}
            )
    if is_k8s and has_sec_ctx and not has_ro_fs:
        findings.append(
            {"rule_id": "IAC-K8S-ROOT-001", "severity": "high", "file": rel, "line": 1, "title": "securityContext declared without readOnlyRootFilesystem: true"}
        )
    return findings


def _audit_terraform(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Check ingress blocks with dangerous port + 0.0.0.0/0 or ::/0
    for m in re.finditer(r"ingress\s*\{([^}]*)\}", text, re.DOTALL):
        block = m.group(1)
        if "0.0.0.0/0" in block or "::/0" in block:
            ports = set(re.findall(r"(?:from_port|to_port)\s*=\s*(\d+)", block))
            exposed = sorted(ports & DANGEROUS_PORTS)
            if exposed:
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    {"rule_id": "IAC-TF-NET-001", "severity": "high", "file": rel, "line": line_no, "title": f"Public ingress exposure on sensitive port(s): {','.join(exposed)}"}
                )
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.search(r'acl\s*=\s*"public-read(?:-write)?"|publicly_accessible\s*=\s*true', stripped):
            findings.append(
                {"rule_id": "IAC-TF-PUB-001", "severity": "high", "file": rel, "line": idx, "title": f"Public cloud resource exposure: {stripped}"}
            )
        if re.search(r"(?:storage_)?encrypted\s*=\s*false\b", stripped):
            findings.append(
                {"rule_id": "IAC-TF-ENC-001", "severity": "medium", "file": rel, "line": idx, "title": f"Encryption explicitly disabled: {stripped}"}
            )
    return findings


def audit_iac_repo(repo: Path, include_tests: bool = False) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    files_checked = 0
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            rel = full.relative_to(repo).as_posix()
            if not include_tests and rel.lower().startswith("evals/fixtures/"):
                continue
            low = fname.lower()
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                files_checked += 1
                findings.extend(_audit_dockerfile(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith(".tf"):
                files_checked += 1
                findings.extend(_audit_terraform(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith((".yml", ".yaml")):
                text = full.read_text(encoding="utf-8", errors="replace")
                if ("apiVersion:" in text and "kind:" in text) or re.search(r"^services\s*:", text, re.MULTILINE):
                    files_checked += 1
                    findings.extend(_audit_k8s_or_compose(text, rel))
    return findings, files_checked


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Zero-dependency Dockerfile, Compose, K8s, and Terraform IaC auditor.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", help="Optional output JSON report path.")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/fixtures/ and test dirs.")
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

    findings, files_checked = audit_iac_repo(repo, include_tests=bool(args.include_tests))
    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "files_checked": files_checked,
        "finding_count": len(findings),
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"IAC_AUDIT: files={files_checked} findings={len(findings)}")
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

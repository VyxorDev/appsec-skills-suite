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


def _extract_dockerfile_identity(text: str, rel: str) -> list[dict[str, Any]]:
    stages: list[dict[str, Any]] = []
    cur: dict[str, Any] = {"user": None, "line": 1, "secret_envs": []}
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"(?i)^FROM\s+", stripped):
            if stages or cur["line"] != 1 or cur["user"] is not None or cur["secret_envs"]:
                stages.append(cur)
            cur = {"user": None, "line": idx, "secret_envs": []}
            continue
        um = re.match(r"(?i)^USER\s+([^\s#]+)", stripped)
        if um:
            cur["user"] = um.group(1)
            cur["line"] = idx
        sm = DOCKER_SECRET_RE.match(stripped)
        if sm:
            key_m = re.match(r"(?i)^(?:ENV|ARG)\s+([A-Z0-9_]+)", stripped)
            val = sm.group(1)
            cur["secret_envs"].append(
                {
                    "key": key_m.group(1) if key_m else "SECRET",
                    "line": idx,
                    "is_hardcoded": not val.startswith(("$", "${")),
                    "value": val,
                }
            )
    stages.append(cur)
    final = stages[-1]
    effective_user = final["user"] or "root"
    is_root = effective_user.lower() in ("root", "0", "0:0")
    return [
        {
            "type": "container_identity",
            "name": f"{rel.rsplit('/', 1)[-1]}:{effective_user}",
            "source": rel,
            "line": final["line"],
            "effective_user": effective_user,
            "runs_as_root": is_root,
            "secret_envs": final["secret_envs"],
            "has_owner": False,
        }
    ]


def _extract_k8s_identities(text: str, rel: str) -> list[dict[str, Any]]:
    identities: list[dict[str, Any]] = []
    docs = re.split(r"^---\s*$", text, flags=re.MULTILINE)
    for doc in docs:
        if "apiVersion:" not in doc or "kind:" not in doc:
            continue
        kind_m = re.search(r"^\s*kind\s*:\s*([A-Za-z0-9]+)", doc, re.MULTILINE)
        name_m = re.search(r"^\s*name\s*:\s*[\"']?([A-Za-z0-9._-]+)[\"']?", doc, re.MULTILINE)
        if not kind_m or not name_m:
            continue
        kind = kind_m.group(1)
        name = name_m.group(1)
        line_no = text.count("\n", 0, max(0, text.find(doc))) + 1
        has_owner = bool(
            re.search(r"(?i)(?:app\.kubernetes\.io/managed-by|\bowner\s*:|\bteam\s*:)", doc)
        )
        if kind == "ServiceAccount":
            automount_false = bool(re.search(r"automountServiceAccountToken\s*:\s*false\b", doc))
            identities.append(
                {
                    "type": "k8s_service_account",
                    "name": name,
                    "source": rel,
                    "line": line_no,
                    "automount_token": not automount_false,
                    "permissions": [],
                    "has_owner": has_owner,
                }
            )
        elif kind in ("Role", "ClusterRole"):
            wildcard_verbs = bool(re.search(r"verbs\s*:\s*\[[^\]]*[\"']?\*[\"']?[^\]]*\]", doc)) or bool(
                re.search(r"^\s*-\s*[\"']?\*[\"']?\s*$", doc, re.MULTILINE)
            )
            wildcard_res = bool(re.search(r"resources\s*:\s*\[[^\]]*[\"']?\*[\"']?[^\]]*\]", doc))
            perms: list[str] = []
            if wildcard_verbs:
                perms.append("verbs:*")
            if wildcard_res:
                perms.append("resources:*")
            identities.append(
                {
                    "type": "k8s_rbac_binding",
                    "name": name,
                    "source": rel,
                    "line": line_no,
                    "kind": kind,
                    "wildcard_verbs": wildcard_verbs,
                    "wildcard_resources": wildcard_res,
                    "permissions": perms,
                    "has_owner": has_owner,
                }
            )
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            is_cluster_admin = bool(re.search(r"name\s*:\s*[\"']?cluster-admin[\"']?", doc))
            if is_cluster_admin:
                identities.append(
                    {
                        "type": "k8s_rbac_binding",
                        "name": name,
                        "source": rel,
                        "line": line_no,
                        "kind": kind,
                        "wildcard_verbs": True,
                        "wildcard_resources": True,
                        "permissions": ["cluster-admin"],
                        "has_owner": has_owner,
                    }
                )
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "Pod", "Job", "CronJob"):
            automount_false = bool(re.search(r"automountServiceAccountToken\s*:\s*false\b", doc))
            if not automount_false:
                sa_m = re.search(r"serviceAccountName\s*:\s*[\"']?([A-Za-z0-9._-]+)[\"']?", doc)
                identities.append(
                    {
                        "type": "k8s_service_account",
                        "name": sa_m.group(1) if sa_m else f"{name}:default",
                        "source": rel,
                        "line": line_no,
                        "automount_token": True,
                        "permissions": [],
                        "has_owner": has_owner,
                    }
                )
    return identities


def _extract_tf_or_iam_identities(text: str, rel: str) -> list[dict[str, Any]]:
    identities: list[dict[str, Any]] = []
    if rel.lower().endswith(".tf"):
        for m in re.finditer(
            r'resource\s+"(aws_iam_policy|aws_iam_role_policy|aws_iam_role|google_project_iam_member|google_project_iam_binding)"\s+"([^"]+)"\s*\{',
            text,
        ):
            rtype, rname = m.group(1), m.group(2)
            start = m.start()
            line_no = text.count("\n", 0, start) + 1
            # Grab bounded slice until next top-level resource or 2000 chars
            nxt = text.find('\nresource "', m.end())
            block = text[start : nxt if nxt != -1 else min(len(text), start + 4000)]
            wildcard_action = bool(re.search(r'"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])', block)) or bool(
                re.search(r"actions\s*=\s*\[\s*\"\*\"\s*\]", block)
            )
            wildcard_resource = bool(re.search(r'"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])', block)) or bool(
                re.search(r"resources\s*=\s*\[\s*\"\*\"\s*\]", block)
            )
            wildcard_principal = bool(re.search(r'"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*"\s*\})', block))
            gcp_admin = bool(re.search(r'role\s*=\s*"roles/(?:owner|editor)"', block))
            has_owner = bool(re.search(r'(?i)\b(?:owner|team|managed_by)\s*=', block))
            perms: list[str] = []
            if wildcard_action:
                perms.append("Action:*")
            if wildcard_resource:
                perms.append("Resource:*")
            if gcp_admin:
                perms.append("roles/owner_or_editor")
            identities.append(
                {
                    "type": "iam_policy" if "policy" in rtype else "iam_principal",
                    "name": rname,
                    "source": rel,
                    "line": line_no,
                    "credential_type": "federated_oidc" if "role" in rtype else "policy",
                    "permissions": perms,
                    "wildcard_action": wildcard_action or gcp_admin,
                    "wildcard_resource": wildcard_resource or gcp_admin,
                    "wildcard_principal": wildcard_principal,
                    "has_owner": has_owner,
                }
            )
    elif rel.lower().endswith(".json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return identities
        if isinstance(data, dict) and isinstance(data.get("Statement"), list):
            for idx, stmt in enumerate(data["Statement"], start=1):
                if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                    continue
                act = stmt.get("Action")
                res = stmt.get("Resource")
                prin = stmt.get("Principal")
                w_act = act == "*" or (isinstance(act, list) and "*" in act)
                w_res = res == "*" or (isinstance(res, list) and "*" in res)
                w_prin = prin == "*" or (isinstance(prin, dict) and any(v == "*" for v in prin.values()))
                perms = (["Action:*"] if w_act else []) + (["Resource:*"] if w_res else [])
                identities.append(
                    {
                        "type": "iam_policy",
                        "name": str(stmt.get("Sid") or f"{rel.rsplit('/', 1)[-1]}:stmt{idx}"),
                        "source": rel,
                        "line": 1,
                        "credential_type": "policy",
                        "permissions": perms,
                        "wildcard_action": w_act,
                        "wildcard_resource": w_res,
                        "wildcard_principal": w_prin,
                        "has_owner": bool(data.get("Owner") or data.get("owner")),
                    }
                )
    return identities


def extract_iac_identities(repo: Path, include_tests: bool = False) -> list[dict[str, Any]]:
    """Extract Non-Human Identities across Dockerfiles, K8s manifests, Terraform, and IAM JSON."""
    identities: list[dict[str, Any]] = []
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
            low = fname.lower()
            try:
                if full.stat().st_size > 2 * 1024 * 1024:
                    continue
                raw = full.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                identities.extend(_extract_dockerfile_identity(text, rel))
            elif low.endswith(".tf") or (low.endswith(".json") and ("iam" in low or "policy" in low)):
                identities.extend(_extract_tf_or_iam_identities(text, rel))
            elif low.endswith((".yml", ".yaml")) and "apiVersion:" in text and "kind:" in text:
                identities.extend(_extract_k8s_identities(text, rel))
    return identities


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

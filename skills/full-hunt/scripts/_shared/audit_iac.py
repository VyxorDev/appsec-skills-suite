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


def _check_dockerignore(full: Path, text: str, rel: str) -> list[dict[str, Any]]:
    if re.search(r"(?im)^\s*(?:COPY|ADD)\s+(?:--[^\s]+\s+)*\.\s+\.", text):
        if not (full.parent / ".dockerignore").is_file():
            return [{
                "rule_id": "IAC-DOCK-DOCKERIGNORE-001",
                "severity": "medium",
                "cwe": "CWE-200",
                "file": rel,
                "line": 1,
                "title": "COPY/ADD . . used without a sibling .dockerignore (risks leaking .git/.env/secrets into image layers)",
            }]
    return []


def _check_yaml_anchor_bomb(text: str, rel: str) -> list[dict[str, Any]]:
    anchors = re.findall(r"&[A-Za-z0-9_-]+", text)
    aliases = re.findall(r"\*[A-Za-z0-9_-]+", text)
    if len(anchors) >= 5 and len(aliases) >= 12:
        return [{
            "rule_id": "IAC-YAML-BOMB-001",
            "severity": "high",
            "cwe": "CWE-776",
            "file": rel,
            "line": 1,
            "title": f"Potential YAML anchor/alias bomb ({len(anchors)} anchors, {len(aliases)} aliases)",
        }]
    return []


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
    # Plaintext secrets inside ConfigMap data blocks
    for doc in re.split(r"^---\s*$", text, flags=re.MULTILINE):
        if re.search(r"^\s*kind\s*:\s*ConfigMap\b", doc, re.MULTILINE):
            in_data = False
            for offset, raw_ln in enumerate(doc.splitlines()):
                if re.match(r"^data\s*:", raw_ln):
                    in_data = True
                    continue
                if in_data and raw_ln and not raw_ln.startswith((" ", "\t")):
                    in_data = False
                if in_data and re.search(r"(?i)\b[A-Z0-9_]*(?:PASSWORD|SECRET|API_?KEY|TOKEN|PRIVATE_?KEY)[A-Z0-9_]*\s*:\s*[\"']?[A-Za-z0-9/+_=.-]{8,}", raw_ln):
                    findings.append({
                        "rule_id": "IAC-K8S-CM-SECRET-001",
                        "severity": "high",
                        "cwe": "CWE-312",
                        "file": rel,
                        "line": max(1, offset + 1),
                        "title": "Plaintext secret-like key stored in Kubernetes ConfigMap instead of Secret",
                    })
    return findings


def _audit_proxy_config(text: str, rel: str) -> list[dict[str, Any]]:
    """Audit Nginx, Caddy, and Apache configs for autoindex, alias traversal, missing HSTS/CSP, and exposed /.git|/metrics."""
    findings: list[dict[str, Any]] = []
    has_server = bool(re.search(r"(?i)(?:server\s*\{|<VirtualHost|\{\s*$|\breverse_proxy\b)", text))
    if has_server and not re.search(r"(?i)Strict-Transport-Security", text):
        findings.append({"rule_id": "IAC-PROXY-001", "severity": "medium", "cwe": "CWE-319", "file": rel, "line": 1, "title": "Reverse-proxy config missing Strict-Transport-Security (HSTS) header"})
    if has_server and not re.search(r"(?i)Content-Security-Policy", text):
        findings.append({"rule_id": "IAC-PROXY-001", "severity": "low", "cwe": "CWE-693", "file": rel, "line": 1, "title": "Reverse-proxy config missing Content-Security-Policy (CSP) header"})
    for idx, line in enumerate(text.splitlines(), start=1):
        st = line.strip()
        if st.startswith("#"):
            continue
        if re.search(r"(?i)(?:autoindex\s+on|Options\s+\+?Indexes)", st):
            findings.append({"rule_id": "IAC-PROXY-001", "severity": "medium", "cwe": "CWE-548", "file": rel, "line": idx, "title": f"Directory listing enabled: {st}"})
        if re.search(r"(?i)location\s+/[A-Za-z0-9_-]+\s*\{[^}]*\balias\s+/[^;]*", st):
            findings.append({"rule_id": "IAC-PROXY-001", "severity": "high", "cwe": "CWE-22", "file": rel, "line": idx, "title": "Nginx location without trailing slash paired with alias (off-by-slash traversal risk)"})
        if re.search(r"(?i)(?:location\s+/?(?:metrics|\.git)\b|reverse_proxy.*metrics)", st) and not re.search(r"(?i)deny\s+all", text):
            findings.append({"rule_id": "IAC-PROXY-001", "severity": "high", "cwe": "CWE-200", "file": rel, "line": idx, "title": f"Sensitive path exposed in proxy config without deny all: {st}"})
    # Multi-line nginx alias check: location /static { \n alias /var/www/static/; }
    for m in re.finditer(r"(?i)location\s+(/[A-Za-z0-9_-]+)\s*\{([^}]*)\}", text):
        loc_path, body = m.group(1), m.group(2)
        if not loc_path.endswith("/") and re.search(r"\balias\s+/", body):
            ln = text.count("\n", 0, m.start()) + 1
            findings.append({"rule_id": "IAC-PROXY-001", "severity": "high", "cwe": "CWE-22", "file": rel, "line": ln, "title": f"Nginx location '{loc_path}' lacks trailing slash with alias (path traversal risk)"})
    return findings


def _audit_db_config(text: str, rel: str) -> list[dict[str, Any]]:
    """Audit SQL migrations and pg_hba.conf for GRANT ALL, SUPERUSER, wildcard %, trust auth, and plaintext creds."""
    findings: list[dict[str, Any]] = []
    is_hba = rel.lower().endswith("pg_hba.conf")
    for idx, line in enumerate(text.splitlines(), start=1):
        st = line.strip()
        if not st or st.startswith(("#", "--")):
            continue
        if is_hba and re.search(r"\btrust\s*$", st):
            findings.append({"rule_id": "IAC-DB-001", "severity": "critical", "cwe": "CWE-306", "file": rel, "line": idx, "title": f"PostgreSQL pg_hba.conf uses passwordless 'trust' auth: {st}"})
        if re.search(r"(?i)\bGRANT\s+ALL\b", st):
            findings.append({"rule_id": "IAC-DB-001", "severity": "high", "cwe": "CWE-250", "file": rel, "line": idx, "title": f"Overly permissive database GRANT ALL: {st}"})
        if re.search(r"(?i)\bSUPERUSER\b", st):
            findings.append({"rule_id": "IAC-DB-001", "severity": "high", "cwe": "CWE-250", "file": rel, "line": idx, "title": f"Database SUPERUSER privilege granted: {st}"})
        if re.search(r"""(?i)['"]%['"]""", st) and re.search(r"(?i)\b(?:GRANT|CREATE\s+USER|IDENTIFIED\s+BY)\b", st):
            findings.append({"rule_id": "IAC-DB-001", "severity": "high", "cwe": "CWE-284", "file": rel, "line": idx, "title": f"Wildcard '%' database host allows remote access from any IP: {st}"})
        if re.search(r"""(?i)\bIDENTIFIED\s+BY\s+['"][^'"]{4,}['"]|\bWITH\s+(?:ENCRYPTED\s+)?PASSWORD\s+['"][^'"]{4,}['"]""", st):
            findings.append({"rule_id": "IAC-DB-001", "severity": "critical", "cwe": "CWE-798", "file": rel, "line": idx, "title": "Plaintext credential hardcoded in SQL migration/config"})
    return findings


def _audit_mobile_manifest(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    low = rel.lower()
    if low.endswith("androidmanifest.xml"):
        if re.search(r'android:debuggable\s*=\s*"true"', text):
            findings.append({"rule_id": "MOB-ANDROID-001", "severity": "high", "cwe": "CWE-489", "file": rel, "line": 1, "title": "AndroidManifest enables android:debuggable='true'"})
        if re.search(r'android:usesCleartextTraffic\s*=\s*"true"', text):
            findings.append({"rule_id": "MOB-ANDROID-002", "severity": "high", "cwe": "CWE-319", "file": rel, "line": 1, "title": "AndroidManifest permits cleartext HTTP traffic"})
        if re.search(r'android:allowBackup\s*=\s*"true"', text):
            findings.append({"rule_id": "MOB-ANDROID-003", "severity": "medium", "cwe": "CWE-530", "file": rel, "line": 1, "title": "AndroidManifest permits android:allowBackup='true'"})
        for m in re.finditer(r'<(?:activity|service|receiver)\b[^>]*android:exported\s*=\s*"true"[^>]*>', text):
            if "android:permission" not in m.group(0):
                ln = text.count("\n", 0, m.start()) + 1
                findings.append({"rule_id": "MOB-ANDROID-004", "severity": "high", "cwe": "CWE-926", "file": rel, "line": ln, "title": "Exported Android component lacks android:permission"})
    elif low.endswith("info.plist"):
        if re.search(r"<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>", text, re.DOTALL):
            findings.append({"rule_id": "MOB-IOS-001", "severity": "high", "cwe": "CWE-319", "file": rel, "line": 1, "title": "iOS Info.plist disables App Transport Security (NSAllowsArbitraryLoads=true)"})
    return findings


def _audit_serverless(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        st = line.strip()
        if st.startswith("#"):
            continue
        if re.search(r"(?i)AuthType\s*:\s*[\"']?NONE[\"']?", st):
            findings.append({"rule_id": "IAC-SL-PUB-001", "severity": "high", "cwe": "CWE-306", "file": rel, "line": idx, "title": f"Serverless Function URL allows unauthenticated access: {st}"})
        if re.search(r"""(?i)Resource\s*:\s*["']\*["']""", st):
            findings.append({"rule_id": "IAC-SL-IAM-001", "severity": "high", "cwe": "CWE-250", "file": rel, "line": idx, "title": f"Wildcard IAM Resource '*' in serverless config: {st}"})
        if re.search(r"""(?i)\b[A-Z0-9_]*(?:API_?KEY|SECRET|PASSWORD|TOKEN)[A-Z0-9_]*\s*[:=]\s*["'][^"'${\s]{8,}["']""", st):
            findings.append({"rule_id": "IAC-SL-SECRET-001", "severity": "high", "cwe": "CWE-798", "file": rel, "line": idx, "title": "Plaintext secret literal in serverless/worker environment config"})
    return findings


def _audit_helm_or_kustomize(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if re.search(r"(?i)image\s*:\s*[^\s\"']+:latest\b", text):
        findings.append({"rule_id": "IAC-HELM-LATEST-001", "severity": "medium", "cwe": "CWE-829", "file": rel, "line": 1, "title": "Helm/Kustomize template references mutable ':latest' image tag"})
    if re.search(r"\bcontainers\s*:", text) and not re.search(r"\blimits\s*:", text):
        findings.append({"rule_id": "IAC-HELM-LIMITS-001", "severity": "medium", "cwe": "CWE-770", "file": rel, "line": 1, "title": "Helm/Kustomize container spec missing resources.limits"})
    if re.search(r"\bprivileged\s*:\s*true\b", text):
        findings.append({"rule_id": "IAC-HELM-PRIV-001", "severity": "critical", "cwe": "CWE-250", "file": rel, "line": 1, "title": "Helm/Kustomize template enables privileged: true"})
    if re.search(r"kind\s*:\s*(?:Deployment|StatefulSet|Pod)", text) and "automountServiceAccountToken: false" not in text:
        findings.append({"rule_id": "IAC-HELM-SATOKEN-001", "severity": "low", "cwe": "CWE-250", "file": rel, "line": 1, "title": "Helm/Kustomize workload omits automountServiceAccountToken: false"})
    return findings


def _audit_dns_config(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    has_spf = bool(re.search(r"v=spf1", text, re.IGNORECASE))
    has_dmarc_reject = bool(re.search(r"v=DMARC1[^\n]*p=reject", text, re.IGNORECASE))
    has_caa = bool(re.search(r"\bCAA\b", text))
    has_dkim = bool(re.search(r"_domainkey", text, re.IGNORECASE))
    if not has_spf:
        findings.append({"rule_id": "DNS-SPF-001", "severity": "medium", "cwe": "CWE-290", "file": rel, "line": 1, "title": "DNS zone/config missing SPF record (v=spf1)"})
    if not has_dkim:
        findings.append({"rule_id": "DNS-DKIM-001", "severity": "low", "cwe": "CWE-290", "file": rel, "line": 1, "title": "DNS zone/config missing DKIM selector (_domainkey)"})
    if not has_dmarc_reject:
        findings.append({"rule_id": "DNS-DMARC-001", "severity": "medium", "cwe": "CWE-290", "file": rel, "line": 1, "title": "DNS zone/config missing strict DMARC policy (p=reject)"})
    if not has_caa:
        findings.append({"rule_id": "DNS-CAA-001", "severity": "low", "cwe": "CWE-295", "file": rel, "line": 1, "title": "DNS zone/config missing CAA certificate-issuance record"})
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(r"(?i)\bCNAME\b[^\n]*(?:github\.io|s3\.amazonaws\.com|herokuapp\.com|azurewebsites\.net)", line):
            findings.append({"rule_id": "DNS-TAKEOVER-001", "severity": "high", "cwe": "CWE-350", "file": rel, "line": idx, "title": f"Potential dangling CNAME subdomain takeover target: {line.strip()}"})
    return findings


def _audit_terraform(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Check ingress blocks with non-443 port + 0.0.0.0/0 or ::/0
    for m in re.finditer(r"ingress\s*\{([^}]*)\}", text, re.DOTALL):
        block = m.group(1)
        if "0.0.0.0/0" in block or "::/0" in block:
            ports = set(re.findall(r"(?:from_port|to_port)\s*=\s*(\d+)", block))
            exposed = sorted(p for p in ports if p != "443")
            if exposed:
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    {"rule_id": "IAC-TF-NET-001", "severity": "high", "file": rel, "line": line_no, "title": f"Public ingress exposure on non-443 port(s): {','.join(exposed)}"}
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
        if re.search(r'(?i)(?:principal\s*=\s*\\?"\*\\?"|\\?"(?:AWS|Principal)\\?"\s*:\s*\\?"\*\\?")', stripped):
            findings.append(
                {"rule_id": "IAC-TF-IAM-PRINCIPAL-001", "severity": "critical", "cwe": "CWE-284", "file": rel, "line": idx, "title": f"Wildcard IAM Principal '*' exposes resource broadly: {stripped}"}
            )
    # Flag aws_ebs_volume / aws_db_instance missing encrypted/storage_encrypted = true
    for m in re.finditer(r'resource\s+"(aws_ebs_volume|aws_db_instance)"\s+"([^"]+)"\s*\{', text):
        rtype, rname = m.group(1), m.group(2)
        nxt = text.find('\nresource "', m.end())
        blk = text[m.start() : (nxt if nxt != -1 else len(text))]
        if not re.search(r"(?:storage_)?encrypted\s*=\s*true\b", blk) and not re.search(r"(?:storage_)?encrypted\s*=\s*false\b", blk):
            line_no = text.count("\n", 0, m.start()) + 1
            findings.append(
                {"rule_id": "IAC-TF-ENC-001", "severity": "medium", "cwe": "CWE-311", "file": rel, "line": line_no, "title": f"{rtype}.{rname} does not enable encryption at rest"}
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


def _analyze_rbac_and_iam_escalation(k8s_docs: list[tuple[str, str]], tf_files: list[tuple[str, str]]) -> list[dict[str, Any]]:
    """Build multi-hop privilege escalation paths across K8s RBAC and Terraform IAM."""
    findings: list[dict[str, Any]] = []

    # 1. K8s RBAC graph: Subject/ServiceAccount <- Binding -> Role/ClusterRole -> Dangerous Perm
    roles: dict[tuple[str, str], dict[str, Any]] = {}
    bindings: list[dict[str, Any]] = []
    dangerous_k8s_res = {"pods/exec", "pods/attach", "secrets", "serviceaccounts/token", "*"}
    dangerous_k8s_verbs = {"impersonate", "escalate", "bind", "create", "*"}

    for rel, text in k8s_docs:
        for doc in re.split(r"^---\s*$", text, flags=re.MULTILINE):
            if "apiVersion:" not in doc or "kind:" not in doc:
                continue
            km = re.search(r"^\s*kind\s*:\s*([A-Za-z0-9]+)", doc, re.MULTILINE)
            nm = re.search(r"^\s*name\s*:\s*[\"']?([A-Za-z0-9._:-]+)[\"']?", doc, re.MULTILINE)
            if not km or not nm:
                continue
            kind, name = km.group(1), nm.group(1)
            line_no = text.count("\n", 0, max(0, text.find(doc))) + 1
            if kind in ("Role", "ClusterRole"):
                verbs = set(re.findall(r"[\"']?(impersonate|escalate|bind|create|\*)[\"']?", "\n".join(re.findall(r"verbs\s*:\s*\[[^\]]*\]|verbs\s*:\s*\n(?:\s*-\s*[^\n]+\n?)+", doc))))
                resources = set(re.findall(r"[\"']?(pods/exec|pods/attach|secrets|serviceaccounts/token|\*)[\"']?", "\n".join(re.findall(r"resources\s*:\s*\[[^\]]*\]|resources\s*:\s*\n(?:\s*-\s*[^\n]+\n?)+", doc))))
                risks: list[str] = []
                if "*" in verbs:
                    risks.append("verbs:*")
                if "*" in resources:
                    risks.append("resources:*")
                if "pods/exec" in resources and (verbs & {"create", "*"}):
                    risks.append("pods/exec")
                if "secrets" in resources:
                    risks.append("secrets-access")
                for v in ("impersonate", "escalate", "bind"):
                    if v in verbs:
                        risks.append(f"verb:{v}")
                if risks:
                    roles[(kind, name)] = {"file": rel, "line": line_no, "risks": sorted(set(risks))}
            elif kind in ("RoleBinding", "ClusterRoleBinding"):
                role_ref = re.search(r"roleRef\s*:[\s\S]{0,240}?kind\s*:\s*([A-Za-z0-9]+)[\s\S]{0,120}?name\s*:\s*[\"']?([A-Za-z0-9._:-]+)[\"']?", doc)
                subjects = re.findall(r"-\s*kind\s*:\s*([A-Za-z0-9]+)[\s\S]{0,120}?name\s*:\s*[\"']?([A-Za-z0-9._:-]+)[\"']?", doc)
                if role_ref:
                    bindings.append({
                        "file": rel,
                        "line": line_no,
                        "binding_kind": kind,
                        "binding_name": name,
                        "role_kind": role_ref.group(1),
                        "role_name": role_ref.group(2),
                        "subjects": subjects or [("ServiceAccount", "unknown")],
                    })

    for b in bindings:
        rk = (b["role_kind"], b["role_name"])
        if b["role_name"] == "cluster-admin":
            risks = ["cluster-admin"]
        elif rk in roles:
            risks = roles[rk]["risks"]
        else:
            continue
        for skind, sname in b["subjects"]:
            path = f"{skind}/{sname} -> {b['binding_kind']}/{b['binding_name']} -> {b['role_kind']}/{b['role_name']} -> {','.join(risks)}"
            findings.append({
                "rule_id": "IAC-K8S-RBAC-ESC-001",
                "severity": "critical" if ("cluster-admin" in risks or "verbs:*" in risks or "pods/exec" in risks) else "high",
                "cwe": "CWE-269",
                "file": b["file"],
                "line": b["line"],
                "title": f"K8s RBAC privilege escalation path: {path}",
                "escalation_path": path,
            })

    # 2. Terraform IAM multi-hop escalation: iam:PassRole + compute create, or iam:CreatePolicyVersion
    compute_actions = ("ec2:RunInstances", "lambda:CreateFunction", "ecs:RunTask", "glue:CreateDevEndpoint", "iam:CreatePolicyVersion", "iam:AttachRolePolicy", "iam:PutRolePolicy")
    passrole_holders: list[tuple[str, int, str]] = []
    compute_holders: list[tuple[str, int, str, list[str]]] = []
    for rel, text in tf_files:
        for m in re.finditer(r'resource\s+"(aws_iam_policy|aws_iam_role_policy|aws_iam_role)"\s+"([^"]+)"\s*\{', text):
            rname = m.group(2)
            line_no = text.count("\n", 0, m.start()) + 1
            nxt = text.find('\nresource "', m.end())
            block = text[m.start() : (nxt if nxt != -1 else len(text))]
            has_passrole = "iam:PassRole" in block or ('"Action"' in block and re.search(r'"\*"', block))
            matched_compute = [act for act in compute_actions if act in block]
            if has_passrole:
                passrole_holders.append((rel, line_no, rname))
            if matched_compute:
                compute_holders.append((rel, line_no, rname, matched_compute))
            if has_passrole and matched_compute:
                path = f"{rname} -> iam:PassRole + {','.join(matched_compute)}"
                findings.append({
                    "rule_id": "IAC-TF-IAM-ESC-001",
                    "severity": "critical",
                    "cwe": "CWE-269",
                    "file": rel,
                    "line": line_no,
                    "title": f"Terraform IAM escalation path: {path}",
                    "escalation_path": path,
                })
            elif "iam:CreatePolicyVersion" in matched_compute or "iam:AttachRolePolicy" in matched_compute:
                path = f"{rname} -> {','.join(matched_compute)} -> admin-equivalent"
                findings.append({
                    "rule_id": "IAC-TF-IAM-ESC-001",
                    "severity": "high",
                    "cwe": "CWE-269",
                    "file": rel,
                    "line": line_no,
                    "title": f"Terraform IAM self-escalation permission: {path}",
                    "escalation_path": path,
                })
    # Cross-resource PassRole + compute create in same module
    if passrole_holders and compute_holders:
        pr_rel, pr_line, pr_name = passrole_holders[0]
        for c_rel, _, c_name, c_acts in compute_holders:
            if c_name != pr_name and any(a in ("ec2:RunInstances", "lambda:CreateFunction", "ecs:RunTask") for a in c_acts):
                path = f"{pr_name} (iam:PassRole) -> {c_name} ({','.join(c_acts)})"
                findings.append({
                    "rule_id": "IAC-TF-IAM-ESC-001",
                    "severity": "high",
                    "cwe": "CWE-269",
                    "file": pr_rel,
                    "line": pr_line,
                    "title": f"Cross-resource Terraform IAM escalation path: {path}",
                    "escalation_path": path,
                })
                break
    return findings


def audit_iac_repo(repo: Path, include_tests: bool = False) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    files_checked = 0
    k8s_docs: list[tuple[str, str]] = []
    tf_files: list[tuple[str, str]] = []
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
                dtext = full.read_text(encoding="utf-8", errors="replace")
                findings.extend(_audit_dockerfile(dtext, rel))
                findings.extend(_check_dockerignore(full, dtext, rel))
            elif low.endswith(".tf"):
                files_checked += 1
                text = full.read_text(encoding="utf-8", errors="replace")
                tf_files.append((rel, text))
                findings.extend(_audit_terraform(text, rel))
                if "aws_route53_record" in text or "cloudflare_record" in text:
                    findings.extend(_audit_dns_config(text, rel))
            elif low in ("androidmanifest.xml", "info.plist"):
                files_checked += 1
                findings.extend(_audit_mobile_manifest(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low in ("serverless.yml", "serverless.yaml", "wrangler.toml", "template.yaml", "template.yml"):
                files_checked += 1
                findings.extend(_audit_serverless(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith(".zone"):
                files_checked += 1
                findings.extend(_audit_dns_config(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith((".conf", ".htaccess")) or low in ("caddyfile", "nginx.conf", "httpd.conf", "apache2.conf", "pg_hba.conf"):
                files_checked += 1
                text = full.read_text(encoding="utf-8", errors="replace")
                if low == "pg_hba.conf":
                    findings.extend(_audit_db_config(text, rel))
                else:
                    findings.extend(_audit_proxy_config(text, rel))
            elif low.endswith(".sql"):
                files_checked += 1
                findings.extend(_audit_db_config(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith((".yml", ".yaml")):
                text = full.read_text(encoding="utf-8", errors="replace")
                findings.extend(_check_yaml_anchor_bomb(text, rel))
                if "/templates/" in f"/{rel.lower()}" or low == "kustomization.yaml":
                    files_checked += 1
                    findings.extend(_audit_helm_or_kustomize(text, rel))
                if ("apiVersion:" in text and "kind:" in text) or re.search(r"^services\s*:", text, re.MULTILINE):
                    files_checked += 1
                    if "apiVersion:" in text and "kind:" in text:
                        k8s_docs.append((rel, text))
                    findings.extend(_audit_k8s_or_compose(text, rel))
    if k8s_docs:
        has_workload = any(re.search(r"^\s*kind\s*:\s*(?:Deployment|StatefulSet|DaemonSet|Pod)\b", t, re.MULTILINE) for _, t in k8s_docs)
        has_netpol = any(re.search(r"^\s*kind\s*:\s*NetworkPolicy\b", t, re.MULTILINE) for _, t in k8s_docs)
        if has_workload and not has_netpol:
            findings.append({
                "rule_id": "IAC-K8S-NETPOL-001",
                "severity": "medium",
                "cwe": "CWE-284",
                "file": k8s_docs[0][0],
                "line": 1,
                "title": "Kubernetes workload manifests found without any NetworkPolicy definition",
            })
    if k8s_docs or tf_files:
        findings.extend(_analyze_rbac_and_iam_escalation(k8s_docs, tf_files))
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

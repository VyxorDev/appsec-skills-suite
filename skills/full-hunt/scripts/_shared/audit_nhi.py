#!/usr/bin/env python3
"""Zero-dependency Non-Human Identity (NHI) inventory & over-privilege auditor (OWASP ASI03)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from audit_iac import extract_iac_identities  # noqa: E402
from audit_workflows import extract_workflow_identities  # noqa: E402
from scan_secrets import (  # noqa: E402
    PROVIDER_SIGNATURES,
    _is_noise,
    _shannon_entropy,
    redact_secret,
)

SCHEMA_VERSION = "1.0.0"
MAX_FILE_BYTES = 2 * 1024 * 1024
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"}
)
MCP_CONFIG_NAMES = frozenset({"mcp.json", ".mcp.json", "mcp_config.json", "claude_desktop_config.json"})
SECRET_KEY_RE = re.compile(r"(?i)(?:TOKEN|API_?KEY|SECRET|PASSW(?:OR)?D|CREDENTIAL|PRIVATE_?KEY|AUTH)")


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", value.lower()).strip("-") or "unnamed"


def _risk_level(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "info"


def _check_secret_literal(val: str) -> tuple[bool, str]:
    """Return (is_secret_like, redacted_preview). NEVER returns raw secret."""
    if not val:
        return False, ""
    if val.startswith("${") and val.endswith("}"):
        return False, ""
    if val.startswith("$") or val.lower().startswith("env:"):
        return False, ""
    if _is_noise(val):
        return False, ""
    for _name, _sev, regex in PROVIDER_SIGNATURES:
        m = regex.search(val)
        if m:
            return True, redact_secret(m.group(1))
    if len(val) >= 20 and _shannon_entropy(val) >= 4.0:
        return True, redact_secret(val)
    if len(val) >= 8:
        return True, redact_secret(val)
    return False, ""


def _read_codeowners_text(repo: Path) -> str:
    for p in (repo / "CODEOWNERS", repo / ".github" / "CODEOWNERS"):
        if p.is_file():
            try:
                return p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""
    return ""


def _extract_mcp_identities(cfg_path: Path, display_source: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    try:
        if cfg_path.stat().st_size > MAX_FILE_BYTES:
            return items
        raw = cfg_path.read_bytes()
        if b"\x00" in raw[:4096]:
            return items
        data = json.loads(raw.decode("utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return items
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return items
    for srv_name in sorted(servers.keys()):
        srv = servers[srv_name]
        if not isinstance(srv, dict):
            continue
        env = srv.get("env")
        if not isinstance(env, dict):
            continue
        for env_k in sorted(env.keys()):
            if not SECRET_KEY_RE.search(env_k):
                continue
            env_v = str(env[env_k]).strip()
            is_ref = (env_v.startswith("${") and env_v.endswith("}")) or env_v.startswith("$") or env_v.lower().startswith("env:")
            if is_ref:
                items.append(
                    {
                        "type": "mcp_env_token",
                        "name": f"{srv_name}:{env_k}",
                        "source": display_source,
                        "line": 1,
                        "credential_type": "env_ref",
                        "is_hardcoded": False,
                        "redacted_preview": None,
                        "permissions": [env_k.lower()],
                        "has_owner": False,
                    }
                )
            else:
                is_sec, preview = _check_secret_literal(env_v)
                if is_sec:
                    items.append(
                        {
                            "type": "mcp_env_token",
                            "name": f"{srv_name}:{env_k}",
                            "source": display_source,
                            "line": 1,
                            "credential_type": "hardcoded_static",
                            "is_hardcoded": True,
                            "redacted_preview": preview,
                            "permissions": [env_k.lower()],
                            "has_owner": False,
                        }
                    )
    return items


def _score_and_emit(
    raw_items: list[dict[str, Any]],
    codeowners_text: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    identities: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    co_protects_gh = ".github" in codeowners_text

    for raw in sorted(raw_items, key=lambda x: (str(x.get("source", "")), int(x.get("line", 1)), str(x.get("name", "")))):
        itype = str(raw["type"])
        name = str(raw["name"])
        source = str(raw["source"]).replace("\\", "/")
        line = int(raw.get("line", 1))
        nhi_id = f"nhi:{_slug(itype)}:{_slug(name)}"
        flags: list[str] = []
        blast = 0

        # Ownership check
        has_owner = bool(raw.get("has_owner"))
        if itype in ("gha_github_token", "gha_oidc_role") and co_protects_gh:
            has_owner = True
        if not has_owner and itype in ("iam_policy", "iam_principal", "k8s_service_account", "k8s_rbac_binding"):
            flags.append("unowned")
            blast += 10
            findings.append(
                {
                    "rule_id": "NHI-OWNER-001",
                    "nhi_id": nhi_id,
                    "severity": "low",
                    "cwe": "CWE-1188",
                    "owasp_agentic": "ASI03",
                    "nist_ai_ssdf": "PO.1.1",
                    "file": source,
                    "line": line,
                    "title": f"Unowned NHI '{name}' lacks owner/team/managed-by metadata",
                }
            )

        # Type-specific checks
        if itype == "mcp_env_token":
            if raw.get("is_hardcoded"):
                flags.append("long_lived_hardcoded")
                blast += 30
                preview = raw.get("redacted_preview") or "****"
                findings.append(
                    {
                        "rule_id": "NHI-LIFE-001",
                        "nhi_id": nhi_id,
                        "severity": "high",
                        "cwe": "CWE-798",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PS.1.1",
                        "file": source,
                        "line": line,
                        "title": f"Hardcoded long-lived NHI credential in MCP config '{name}' ({preview})",
                        "redacted": preview,
                    }
                )

        elif itype == "gha_github_token":
            if raw.get("write_all") or raw.get("missing_permissions"):
                flags.append("wildcard_permissions")
                blast += 40
                reason = "permissions: write-all" if raw.get("write_all") else "missing top-level permissions:"
                findings.append(
                    {
                        "rule_id": "NHI-PRIV-001",
                        "nhi_id": nhi_id,
                        "severity": "high",
                        "cwe": "CWE-250",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"Over-privileged GitHub Actions token ({reason})",
                    }
                )
            if raw.get("pull_request_target") or raw.get("self_hosted"):
                flags.append("untrusted_exposure")
                blast += 20

        elif itype == "gha_oidc_role":
            if raw.get("pull_request_target") or raw.get("unpinned_action"):
                flags.append("broad_oidc_scope")
                blast += 20
                findings.append(
                    {
                        "rule_id": "NHI-SCOPE-001",
                        "nhi_id": nhi_id,
                        "severity": "high",
                        "cwe": "CWE-269",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"OIDC id-token: write exposed to pull_request_target or unpinned action in '{source}'",
                    }
                )

        elif itype == "k8s_service_account":
            if raw.get("automount_token"):
                flags.append("automount_sa_token")
                blast += 20
                findings.append(
                    {
                        "rule_id": "NHI-SCOPE-001",
                        "nhi_id": nhi_id,
                        "severity": "medium",
                        "cwe": "CWE-269",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"Kubernetes ServiceAccount '{name}' does not disable automountServiceAccountToken",
                    }
                )

        elif itype == "k8s_rbac_binding":
            if raw.get("wildcard_verbs") or raw.get("wildcard_resources"):
                flags.append("wildcard_rbac")
                blast += 40
                findings.append(
                    {
                        "rule_id": "NHI-PRIV-001",
                        "nhi_id": nhi_id,
                        "severity": "critical",
                        "cwe": "CWE-250",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"Over-privileged Kubernetes RBAC '{name}' grants wildcard verbs/resources or cluster-admin",
                    }
                )

        elif itype == "iam_policy" or itype == "iam_principal":
            w_act = bool(raw.get("wildcard_action"))
            w_res = bool(raw.get("wildcard_resource"))
            w_prin = bool(raw.get("wildcard_principal"))
            if w_act and w_res:
                flags.extend(["wildcard_action", "wildcard_resource"])
                blast += 40
                findings.append(
                    {
                        "rule_id": "NHI-PRIV-001",
                        "nhi_id": nhi_id,
                        "severity": "critical",
                        "cwe": "CWE-250",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"Over-privileged IAM identity '{name}' grants wildcard action '*' on '*'",
                    }
                )
            elif w_act:
                flags.append("wildcard_action")
                blast += 25
                findings.append(
                    {
                        "rule_id": "NHI-PRIV-001",
                        "nhi_id": nhi_id,
                        "severity": "high",
                        "cwe": "CWE-250",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"Over-privileged IAM identity '{name}' grants wildcard action '*'",
                    }
                )
            if w_prin:
                flags.append("wildcard_principal")
                blast += 20
                findings.append(
                    {
                        "rule_id": "NHI-SCOPE-001",
                        "nhi_id": nhi_id,
                        "severity": "high",
                        "cwe": "CWE-269",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"IAM policy '{name}' trusts wildcard Principal '*'",
                    }
                )

        elif itype == "container_identity":
            secret_envs = raw.get("secret_envs") or []
            hardcoded_envs = [s for s in secret_envs if s.get("is_hardcoded")]
            for s in hardcoded_envs:
                _ok, preview = _check_secret_literal(str(s.get("value", "")))
                if not _ok:
                    preview = "****"
                findings.append(
                    {
                        "rule_id": "NHI-LIFE-001",
                        "nhi_id": nhi_id,
                        "severity": "high",
                        "cwe": "CWE-798",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PS.1.1",
                        "file": source,
                        "line": int(s.get("line", line)),
                        "title": f"Hardcoded secret ENV/ARG '{s.get('key')}' in container image ({preview})",
                        "redacted": preview,
                    }
                )
            if hardcoded_envs:
                flags.append("long_lived_hardcoded")
                blast += 30
            if raw.get("runs_as_root") and secret_envs:
                flags.append("root_with_secrets")
                blast += 20
                findings.append(
                    {
                        "rule_id": "NHI-SCOPE-001",
                        "nhi_id": nhi_id,
                        "severity": "medium",
                        "cwe": "CWE-269",
                        "owasp_agentic": "ASI03",
                        "nist_ai_ssdf": "PO.1.1",
                        "file": source,
                        "line": line,
                        "title": f"Container '{name}' runs as root with secret environment variables",
                    }
                )

        blast = min(100, blast)
        identities.append(
            {
                "nhi_id": nhi_id,
                "type": itype,
                "name": name,
                "source": source,
                "line": line,
                "credential_type": str(raw.get("credential_type", "unknown")),
                "permissions": list(raw.get("permissions", [])),
                "owner": "CODEOWNERS" if (has_owner and co_protects_gh and itype.startswith("gha_")) else ("declared" if has_owner else None),
                "blast_radius": blast,
                "risk_level": _risk_level(blast),
                "flags": sorted(set(flags)),
                "owasp_agentic": "ASI03",
                "nist_ai_ssdf": "PO.1.1",
            }
        )
    return identities, findings


def audit_nhi(
    repo: Path,
    *,
    mcp_configs: list[Path] | None = None,
    include_tests: bool = False,
) -> dict[str, Any]:
    raw_items: list[dict[str, Any]] = []

    # 1. MCP configs inside repo
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            if fname.lower() in MCP_CONFIG_NAMES:
                full = Path(dirpath) / fname
                if full.is_file() and not full.is_symlink():
                    rel = full.relative_to(repo).as_posix()
                    raw_items.extend(_extract_mcp_identities(full, rel))

    # Explicit external MCP configs
    for cfg in mcp_configs or []:
        if cfg.is_file() and not cfg.is_symlink():
            raw_items.extend(_extract_mcp_identities(cfg, cfg.name))

    # 2. GitHub Actions workflows
    wf_dir = repo / ".github" / "workflows"
    if wf_dir.is_dir():
        for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
            if wf.is_file() and not wf.is_symlink():
                rel = wf.relative_to(repo).as_posix()
                try:
                    if wf.stat().st_size <= MAX_FILE_BYTES:
                        raw_items.extend(extract_workflow_identities(wf.read_text(encoding="utf-8", errors="replace"), rel))
                except OSError:
                    pass

    # 3. Docker / K8s / Terraform / IAM JSON
    raw_items.extend(extract_iac_identities(repo, include_tests=include_tests))

    codeowners = _read_codeowners_text(repo)
    identities, findings = _score_and_emit(raw_items, codeowners)

    over_priv = sum(1 for f in findings if f["rule_id"] == "NHI-PRIV-001")
    long_lived = sum(1 for f in findings if f["rule_id"] == "NHI-LIFE-001")
    unowned = sum(1 for f in findings if f["rule_id"] == "NHI-OWNER-001")
    max_br = max((i["blast_radius"] for i in identities), default=0)
    avg_br = round(sum(i["blast_radius"] for i in identities) / len(identities), 1) if identities else 0.0

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "summary": {
            "total_identities": len(identities),
            "over_privileged": over_priv,
            "long_lived_hardcoded": long_lived,
            "unowned": unowned,
            "max_blast_radius": max_br,
            "avg_blast_radius": avg_br,
        },
        "identities": identities,
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Non-Human Identity (NHI) inventory and over-privilege auditor.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--mcp-config", action="append", default=[], help="Optional external MCP config JSON (repeatable).")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/ and tests/ directories.")
    parser.add_argument("--out", help="Optional output report path.")
    parser.add_argument("--format", default="json", choices=("json", "sarif"), help="Output report format (default: json).")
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

    extra_cfgs = [Path(p).resolve() for p in args.mcp_config]
    report = audit_nhi(repo, mcp_configs=extra_cfgs, include_tests=bool(args.include_tests))

    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "sarif":
            from export_sarif import build_sarif, to_schema_findings  # noqa: E402

            schema_recs = to_schema_findings(report["findings"], repo.name, skill_source="nhi-audit")
            sarif = build_sarif(schema_recs, category="nhi-audit")
            out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
        else:
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    s = report["summary"]
    print(
        f"NHI_AUDIT: identities={s['total_identities']} findings={report['finding_count']} "
        f"over_priv={s['over_privileged']} hardcoded={s['long_lived_hardcoded']} "
        f"max_blast={s['max_blast_radius']}"
    )
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

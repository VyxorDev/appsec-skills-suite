#!/usr/bin/env python3
"""Offline OpenAPI 3.x & GraphQL SDL security contract linter (OWASP API Top 10)."""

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
MUTATING_METHODS = frozenset({"post", "put", "patch", "delete"})
SENSITIVE_PARAM_RE = re.compile(r"(?i)(?:^|_|-)(?:token|api_?key|password|passwd|secret|access_?key)(?:$|_|-)")
LOCALHOST_URL_RE = re.compile(r"(?i)^http://(?:localhost|127\.0\.0\.1|\[\:\:1\])(?::\d+)?(?:/|$)")
AUTH_DIRECTIVE_RE = re.compile(r"@(?:auth|requireAuth|hasRole|authenticated|authorize)\b", re.IGNORECASE)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _audit_openapi_obj(spec: dict[str, Any], rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # API-TLS-001: Plaintext non-localhost server URL
    servers = spec.get("servers", [])
    if isinstance(servers, list):
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            url = str(srv.get("url", "")).strip()
            if url.lower().startswith("http://") and not LOCALHOST_URL_RE.match(url):
                findings.append(
                    {
                        "rule_id": "API-TLS-001",
                        "severity": "high",
                        "owasp_api": "API8",
                        "file": rel,
                        "title": f"Plaintext HTTP server URL in OpenAPI spec: {url}",
                    }
                )

    global_sec = spec.get("security")
    has_global_auth = isinstance(global_sec, list) and len(global_sec) > 0
    paths = spec.get("paths", {})
    if not isinstance(paths, dict):
        return findings

    for route in sorted(paths.keys()):
        path_item = paths[route]
        if not isinstance(path_item, dict):
            continue
        for method in sorted(path_item.keys()):
            mlow = method.lower()
            if mlow not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                continue
            op = path_item[method]
            if not isinstance(op, dict):
                continue
            op_label = f"{mlow.upper()} {route}"

            # API-AUTH-001: Missing auth on mutating operations or explicit security: []
            if "security" in op:
                op_sec = op["security"]
                if isinstance(op_sec, list) and len(op_sec) == 0 and mlow in MUTATING_METHODS:
                    findings.append(
                        {
                            "rule_id": "API-AUTH-001",
                            "severity": "high",
                            "owasp_api": "API2/API5",
                            "file": rel,
                            "title": f"Mutating operation disables security ({op_label})",
                        }
                    )
            elif not has_global_auth and mlow in MUTATING_METHODS:
                findings.append(
                    {
                        "rule_id": "API-AUTH-001",
                        "severity": "high",
                        "owasp_api": "API2/API5",
                        "file": rel,
                        "title": f"Mutating operation lacks security requirement ({op_label})",
                    }
                )

            # API-SENSITIVE-001 & API-LIMIT-001 on parameters
            params = op.get("parameters", [])
            if isinstance(params, list):
                for param in params:
                    if not isinstance(param, dict):
                        continue
                    pname = str(param.get("name", ""))
                    ploc = str(param.get("in", "")).lower()
                    if ploc in ("query", "path") and SENSITIVE_PARAM_RE.search(pname):
                        findings.append(
                            {
                                "rule_id": "API-SENSITIVE-001",
                                "severity": "high",
                                "owasp_api": "API2",
                                "file": rel,
                                "title": f"Sensitive parameter '{pname}' passed in {ploc} ({op_label})",
                            }
                        )
                    schema = param.get("schema")
                    if isinstance(schema, dict):
                        stype = schema.get("type")
                        if stype == "string" and not any(k in schema for k in ("maxLength", "enum", "format")):
                            findings.append(
                                {
                                    "rule_id": "API-LIMIT-001",
                                    "severity": "medium",
                                    "owasp_api": "API4",
                                    "file": rel,
                                    "title": f"Unbounded string parameter '{pname}' missing maxLength/enum/format ({op_label})",
                                }
                            )
                        elif stype == "array" and "maxItems" not in schema:
                            findings.append(
                                {
                                    "rule_id": "API-LIMIT-001",
                                    "severity": "medium",
                                    "owasp_api": "API4",
                                    "file": rel,
                                    "title": f"Unbounded array parameter '{pname}' missing maxItems ({op_label})",
                                }
                            )

            # API-MASS-001 & API-LIMIT-001 on requestBody
            req_body = op.get("requestBody")
            if mlow in MUTATING_METHODS and isinstance(req_body, dict):
                content = req_body.get("content", {})
                if isinstance(content, dict):
                    for media in content.values():
                        if not isinstance(media, dict):
                            continue
                        bschema = media.get("schema")
                        if not isinstance(bschema, dict):
                            continue
                        if bschema.get("type") == "object" and bschema.get("additionalProperties") is not False:
                            findings.append(
                                {
                                    "rule_id": "API-MASS-001",
                                    "severity": "medium",
                                    "owasp_api": "API3",
                                    "file": rel,
                                    "title": f"Request body schema missing additionalProperties: false ({op_label})",
                                }
                            )
                        props = bschema.get("properties", {})
                        if isinstance(props, dict):
                            for prop_name, ps in sorted(props.items()):
                                if not isinstance(ps, dict):
                                    continue
                                if ps.get("type") == "string" and not any(k in ps for k in ("maxLength", "enum", "format")):
                                    findings.append(
                                        {
                                            "rule_id": "API-LIMIT-001",
                                            "severity": "medium",
                                            "owasp_api": "API4",
                                            "file": rel,
                                            "title": f"Unbounded body field '{prop_name}' missing maxLength/enum/format ({op_label})",
                                        }
                                    )
    return findings


def _audit_openapi_yaml_text(text: str, rel: str) -> list[dict[str, Any]]:
    """Lightweight line-based fallback for OpenAPI YAML specs without PyYAML."""
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        m = re.search(r"url\s*:\s*[\"']?(http://[^\s\"']+)", line, re.IGNORECASE)
        if m and not LOCALHOST_URL_RE.match(m.group(1)):
            findings.append(
                {
                    "rule_id": "API-TLS-001",
                    "severity": "high",
                    "owasp_api": "API8",
                    "file": rel,
                    "line": idx,
                    "title": f"Plaintext HTTP server URL in OpenAPI YAML: {m.group(1)}",
                }
            )
    return findings


def _audit_graphql_sdl(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    has_directives = "directive @" in text
    in_type: str | None = None
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tm = re.match(r"^type\s+(Query|Mutation)\b", stripped)
        if tm:
            in_type = tm.group(1)
            continue
        if stripped == "}":
            in_type = None
            continue
        if in_type == "Query" and re.search(r":\s*\[\s*[A-Za-z_][A-Za-z0-9_!]*\s*\]", stripped):
            if not re.search(r"\b(?:first|limit|take|pageSize)\b", stripped):
                findings.append(
                    {
                        "rule_id": "API-GQL-001",
                        "severity": "high",
                        "owasp_api": "API4",
                        "file": rel,
                        "line": idx,
                        "title": f"Unbounded GraphQL list field without pagination args: {stripped}",
                    }
                )
        if in_type == "Mutation" and ":" in stripped and has_directives and not AUTH_DIRECTIVE_RE.search(stripped):
            findings.append(
                {
                    "rule_id": "API-GQL-002",
                    "severity": "high",
                    "owasp_api": "API5",
                    "file": rel,
                    "line": idx,
                    "title": f"GraphQL Mutation lacks auth directive: {stripped}",
                }
            )
    return findings


def _audit_graphql_config(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(r"(?i)\b(?:introspection|playground)\s*[:=]\s*(?:true|True)\b", line):
            findings.append(
                {
                    "rule_id": "API-GQL-001",
                    "severity": "high",
                    "owasp_api": "API8",
                    "file": rel,
                    "line": idx,
                    "title": f"GraphQL introspection or playground enabled: {line.strip()}",
                }
            )
    if re.search(r"(?i)(?:ApolloServer|GraphQLSchema|strawberry\.Schema|graphene\.Schema)", text):
        if not re.search(r"(?i)(?:depthLimit|queryComplexity|maxDepth|costLimit|QueryDepthLimiter)", text):
            findings.append(
                {
                    "rule_id": "API-GQL-DEPTH-001",
                    "severity": "medium",
                    "owasp_api": "API4",
                    "file": rel,
                    "line": 1,
                    "title": "GraphQL server/schema missing query depth or complexity limit",
                }
            )
    return findings


def _audit_proto_contract(text: str, rel: str) -> list[dict[str, Any]]:
    """Audit Protobuf/gRPC .proto contracts for unauthenticated RPCs and unbounded repeated/bytes fields."""
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        st = line.strip()
        if st.startswith("//"):
            continue
        if re.search(r"\brpc\s+[A-Za-z_]\w*\s*\(", st):
            prev = text.splitlines()[idx - 2] if idx >= 2 else ""
            if not re.search(r"(?i)(?:auth|role|permission|public|unauthenticated)", f"{prev} {st}"):
                findings.append(
                    {
                        "rule_id": "API-GRPC-AUTH-001",
                        "severity": "medium",
                        "owasp_api": "API2",
                        "file": rel,
                        "line": idx,
                        "title": f"gRPC RPC method lacks explicit auth annotation/comment: {st}",
                    }
                )
        if re.search(r"\b(?:repeated|bytes)\s+[A-Za-z_][A-Za-z0-9_.]*\s*=", st) or re.search(r"\brepeated\s+[A-Za-z_][A-Za-z0-9_.]*\s+[A-Za-z_]", st) or re.search(r"\bbytes\s+[A-Za-z_][A-Za-z0-9_]*\s*=", st):
            if not re.search(r"(?i)(?:max_items|max_len|validate\.rules)", st):
                findings.append(
                    {
                        "rule_id": "API-PROTO-LIMIT-001",
                        "severity": "low",
                        "owasp_api": "API4",
                        "file": rel,
                        "line": idx,
                        "title": f"Unbounded Protobuf repeated/bytes field missing validation constraint: {st}",
                    }
                )
    return findings


def _audit_grpc_code(text: str, rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(r"(?:grpc\.insecure_channel|insecure\.NewCredentials|grpc\.WithInsecure\(|ChannelCredentials\.createInsecure)", line):
            findings.append(
                {
                    "rule_id": "API-GRPC-TLS-001",
                    "severity": "high",
                    "owasp_api": "API8",
                    "file": rel,
                    "line": idx,
                    "title": f"Insecure plaintext gRPC channel/credentials: {line.strip()}",
                }
            )
    return findings


def audit_api_repo(repo: Path, include_tests: bool = False) -> tuple[list[dict[str, Any]], int]:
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
            low = fname.lower()
            rel = full.relative_to(repo).as_posix()
            if not include_tests and rel.lower().startswith("evals/fixtures/"):
                continue
            if ("openapi" in low or "swagger" in low) and low.endswith(".json"):
                files_checked += 1
                try:
                    spec = json.loads(full.read_text(encoding="utf-8-sig"))
                    if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec):
                        findings.extend(_audit_openapi_obj(spec, rel))
                except (OSError, json.JSONDecodeError):
                    continue
            elif ("openapi" in low or "swagger" in low) and low.endswith((".yml", ".yaml")):
                files_checked += 1
                findings.extend(_audit_openapi_yaml_text(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith((".graphql", ".gql")):
                files_checked += 1
                findings.extend(_audit_graphql_sdl(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith((".js", ".ts", ".py")) and "graphql" in low:
                files_checked += 1
                findings.extend(_audit_graphql_config(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith(".proto"):
                files_checked += 1
                findings.extend(_audit_proto_contract(full.read_text(encoding="utf-8", errors="replace"), rel))
            elif low.endswith((".py", ".go", ".js", ".ts")) and "grpc" in low:
                files_checked += 1
                findings.extend(_audit_grpc_code(full.read_text(encoding="utf-8", errors="replace"), rel))
    return findings, files_checked


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Offline OpenAPI 3.x and GraphQL SDL security contract linter.")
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

    findings, files_checked = audit_api_repo(repo, include_tests=bool(args.include_tests))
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

    print(f"API_CONTRACTS: files={files_checked} findings={len(findings)}")
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

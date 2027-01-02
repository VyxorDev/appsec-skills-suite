#!/usr/bin/env python3
"""Strictly passive HTTP posture checker and static OpenAPI/Swagger JSON auditor."""

from __future__ import annotations

import argparse
import ipaddress
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "0.1.0"
PROBE_ORIGIN = "https://probe.invalid"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
SENSITIVE_QUERY_NAMES = frozenset(
    {"token", "access_token", "auth_token", "password", "passwd", "api_key", "apikey", "secret", "client_secret"}
)
STATE_CHANGING_METHODS = frozenset({"post", "put", "patch", "delete"})


def _is_loopback(host: str) -> bool:
    clean = host.strip("[]").lower()
    if clean in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _make_finding(
    fid: str,
    title: str,
    category: str,
    severity: str,
    repo: str,
    file_label: str,
    summary: str,
    observed: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "id": fid,
        "title": title,
        "skill_source": "surface-probe",
        "category": category,
        "severity": severity,
        "confidence": "medium",
        "status": "lead",
        "target": {
            "repo": repo,
            "commit": "",
            "file": file_label,
            "line_start": None,
            "line_end": None,
            "symbol": None,
        },
        "evidence": {
            "summary": summary,
            "repro_command": None,
            "observed_output": observed,
            "patch_reference": None,
        },
        "chain_links": [],
        "scrubbed": False,
    }


def _fetch_headers(url: str, method: str, timeout: float, extra_headers: dict[str, str] | None = None) -> tuple[int, list[tuple[str, str]]]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Refusing non-http(s) URL in passive probe: {url!r}")
    req = urllib.request.Request(url, method=method, headers=extra_headers or {})
    ctx = ssl.create_default_context() if parsed.scheme == "https" else None
    try:
        # appsec-ignore: WEB-SSRF-001 -- reason: scheme restricted to http/https and host gated by loopback/--authorized
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return int(resp.status), list(resp.headers.items())
    except urllib.error.HTTPError as err:
        return int(err.code), list(err.headers.items()) if err.headers else []


def cmd_probe_http(args: argparse.Namespace) -> int:
    parsed = urllib.parse.urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        print(f"ERROR: invalid http/https URL: {args.url!r}", file=sys.stderr)
        return 1

    if not _is_loopback(parsed.hostname) and not args.authorized:
        print(
            f"ERROR: refusing to probe non-loopback host {parsed.hostname!r} without --authorized.",
            file=sys.stderr,
        )
        return 2

    try:
        status, raw_headers = _fetch_headers(
            args.url,
            "GET",
            timeout=args.timeout,
            extra_headers={"Origin": PROBE_ORIGIN, "User-Agent": "appsec-skills-suite-passive-probe/2.0"},
        )
    except (OSError, urllib.error.URLError) as exc:
        print(f"ERROR: HTTP GET failed: {exc}", file=sys.stderr)
        return 1

    headers_lower: dict[str, list[str]] = {}
    for k, v in raw_headers:
        headers_lower.setdefault(k.lower(), []).append(v)

    issues: list[dict[str, str]] = []
    is_https = parsed.scheme == "https"

    # Security headers
    csp = "; ".join(headers_lower.get("content-security-policy", []))
    if not csp:
        issues.append({"id": "HTTP-HDR-CSP", "severity": "low", "category": "missing-security-header", "title": "Missing Content-Security-Policy header", "summary": "Response lacks CSP header."})
    if is_https and "strict-transport-security" not in headers_lower:
        issues.append({"id": "HTTP-HDR-HSTS", "severity": "low", "category": "missing-security-header", "title": "Missing Strict-Transport-Security header", "summary": "HTTPS response lacks HSTS header."})
    xcto = " ".join(headers_lower.get("x-content-type-options", [])).lower()
    if "nosniff" not in xcto:
        issues.append({"id": "HTTP-HDR-XCTO", "severity": "low", "category": "missing-security-header", "title": "Missing X-Content-Type-Options: nosniff", "summary": "Response does not enforce nosniff."})
    if "x-frame-options" not in headers_lower and "frame-ancestors" not in csp.lower():
        issues.append({"id": "HTTP-HDR-XFO", "severity": "low", "category": "missing-security-header", "title": "Missing X-Frame-Options or CSP frame-ancestors", "summary": "Response lacks clickjacking frame protection."})
    if "referrer-policy" not in headers_lower:
        issues.append({"id": "HTTP-HDR-RP", "severity": "info", "category": "missing-security-header", "title": "Missing Referrer-Policy header", "summary": "Response lacks explicit Referrer-Policy."})

    # Set-Cookie flags
    for cookie_hdr in headers_lower.get("set-cookie", []):
        low = cookie_hdr.lower()
        cookie_name = cookie_hdr.split("=", 1)[0].strip()
        missing_flags: list[str] = []
        if "httponly" not in low:
            missing_flags.append("HttpOnly")
        if is_https and "secure" not in low:
            missing_flags.append("Secure")
        if "samesite" not in low:
            missing_flags.append("SameSite")
        if missing_flags:
            issues.append(
                {
                    "id": "HTTP-COOKIE-FLAGS",
                    "severity": "medium",
                    "category": "weak-cookie-flags",
                    "title": f"Cookie '{cookie_name}' missing flags: {', '.join(missing_flags)}",
                    "summary": f"Set-Cookie for '{cookie_name}' is missing {', '.join(missing_flags)}.",
                }
            )

    # CORS reflection check (also check OPTIONS if needed)
    acao_vals = headers_lower.get("access-control-allow-origin", [])
    acac_vals = [v.lower().strip() for v in headers_lower.get("access-control-allow-credentials", [])]
    if not acao_vals:
        try:
            _opt_status, opt_headers = _fetch_headers(
                args.url,
                "OPTIONS",
                timeout=args.timeout,
                extra_headers={"Origin": PROBE_ORIGIN, "Access-Control-Request-Method": "GET"},
            )
            for k, v in opt_headers:
                kl = k.lower()
                if kl == "access-control-allow-origin":
                    acao_vals.append(v)
                elif kl == "access-control-allow-credentials":
                    acac_vals.append(v.lower().strip())
        except (OSError, urllib.error.URLError):
            pass

    creds_true = "true" in acac_vals
    for acao in acao_vals:
        acao_s = acao.strip()
        if acao_s == PROBE_ORIGIN and creds_true:
            issues.append(
                {
                    "id": "HTTP-CORS-REFLECT",
                    "severity": "high",
                    "category": "cors-misconfig",
                    "title": "CORS reflects arbitrary Origin with Allow-Credentials: true",
                    "summary": f"Endpoint echoed {PROBE_ORIGIN} in Access-Control-Allow-Origin alongside Allow-Credentials: true.",
                }
            )
        elif acao_s == "*" and creds_true:
            issues.append(
                {
                    "id": "HTTP-CORS-WILDCARD",
                    "severity": "medium",
                    "category": "cors-misconfig",
                    "title": "CORS wildcard '*' paired with Allow-Credentials: true",
                    "summary": "Response combines Access-Control-Allow-Origin: * with Allow-Credentials: true.",
                }
            )

    # Disclosure banners
    for banner in ("server", "x-powered-by"):
        vals = headers_lower.get(banner, [])
        if vals:
            issues.append(
                {
                    "id": f"HTTP-BANNER-{banner.upper().replace('-', '_')}",
                    "severity": "info",
                    "category": "banner-disclosure",
                    "title": f"Server banner disclosed via {banner}",
                    "summary": f"Header {banner}: {vals[0]} exposes runtime/server details.",
                }
            )

    result = {
        "schema_version": "0.2.0",
        "url": args.url,
        "status_code": status,
        "issue_count": len(issues),
        "issues": issues,
    }
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    if args.emit_findings:
        findings = [
            _make_finding(
                fid=f"HTTP-{idx:04d}",
                title=item["title"],
                category=item["category"],
                severity=item["severity"],
                repo=parsed.hostname,
                file_label=parsed.path or "/",
                summary=item["summary"],
                observed=f"HTTP {status} from {parsed.scheme}://{parsed.netloc}{parsed.path or '/'}",
            )
            for idx, item in enumerate(issues, start=1)
        ]
        fp = Path(args.emit_findings).resolve()
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    print(f"PROBED: url={args.url} status={status} issues={len(issues)} out={out_path}")
    return 0


def cmd_audit_openapi(args: argparse.Namespace) -> int:
    spec_path = Path(args.spec).resolve()
    if not spec_path.is_file():
        print(f"ERROR: spec file not found: {spec_path}", file=sys.stderr)
        return 1

    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: invalid OpenAPI JSON: {exc}", file=sys.stderr)
        return 1

    global_security = spec.get("security")
    has_global_auth = isinstance(global_security, list) and len(global_security) > 0
    issues: list[dict[str, str]] = []

    # OpenAPI 3 servers
    for srv in spec.get("servers", []) or []:
        url = str(srv.get("url", ""))
        if "*" in url:
            issues.append(
                {
                    "id": "API-SRV-WILDCARD",
                    "severity": "medium",
                    "category": "openapi-server-misconfig",
                    "title": f"Wildcard server URL in OpenAPI spec: {url}",
                    "summary": "Server URL contains wildcard host.",
                }
            )
        elif url.lower().startswith("http://"):
            host = urllib.parse.urlparse(url).hostname or ""
            if host and not _is_loopback(host):
                issues.append(
                    {
                        "id": "API-SRV-HTTP",
                        "severity": "medium",
                        "category": "openapi-cleartext-server",
                        "title": f"Cleartext HTTP server URL: {url}",
                        "summary": "Non-loopback API server uses unencrypted HTTP.",
                    }
                )

    # Swagger 2 schemes
    schemes = [str(s).lower() for s in (spec.get("schemes") or [])]
    if "http" in schemes and "https" not in schemes:
        issues.append(
            {
                "id": "API-SWAGGER-HTTP",
                "severity": "medium",
                "category": "openapi-cleartext-server",
                "title": "Swagger 2.0 spec allows only cleartext HTTP scheme",
                "summary": "schemes array includes 'http' without 'https'.",
            }
        )

    paths = spec.get("paths") or {}
    for route_path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") or []
        for method, op in sorted(path_item.items()):
            ml = method.lower()
            if ml not in {"get", "post", "put", "patch", "delete", "options", "head"}:
                continue
            if not isinstance(op, dict):
                continue

            if ml in STATE_CHANGING_METHODS:
                if "security" in op:
                    op_sec = op.get("security")
                    authenticated = isinstance(op_sec, list) and len(op_sec) > 0
                else:
                    authenticated = has_global_auth
                if not authenticated:
                    issues.append(
                        {
                            "id": "API-NOAUTH-MUTATION",
                            "severity": "high",
                            "category": "missing-auth-spec",
                            "title": f"Unauthenticated state-changing endpoint: {ml.upper()} {route_path}",
                            "summary": f"Operation {ml.upper()} {route_path} lacks effective global or operation-level security requirement.",
                        }
                    )

            all_params = list(path_params) + list(op.get("parameters") or [])
            for param in all_params:
                if not isinstance(param, dict):
                    continue
                if str(param.get("in", "")).lower() == "query":
                    pname = str(param.get("name", ""))
                    if pname.lower() in SENSITIVE_QUERY_NAMES:
                        issues.append(
                            {
                                "id": "API-SECRET-QUERY",
                                "severity": "medium",
                                "category": "secret-in-query",
                                "title": f"Sensitive query parameter '{pname}' on {ml.upper()} {route_path}",
                                "summary": f"Parameter '{pname}' is declared in: query and may leak into logs/Referer headers.",
                            }
                        )

    result = {
        "schema_version": "0.2.0",
        "spec_file": spec_path.name,
        "issue_count": len(issues),
        "issues": issues,
    }
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    if args.emit_findings:
        findings = [
            _make_finding(
                fid=f"API-{idx:04d}",
                title=item["title"],
                category=item["category"],
                severity=item["severity"],
                repo=str(spec.get("info", {}).get("title") or spec_path.stem),
                file_label=spec_path.name,
                summary=item["summary"],
            )
            for idx, item in enumerate(issues, start=1)
        ]
        fp = Path(args.emit_findings).resolve()
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")

    print(f"AUDITED: spec={spec_path.name} issues={len(issues)} out={out_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Passive HTTP posture checker and static OpenAPI/Swagger JSON auditor."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_http = sub.add_parser("probe-http", help="Run strictly passive GET/OPTIONS checks on a URL.")
    p_http.add_argument("--url", required=True)
    p_http.add_argument("--authorized", action="store_true", help="Required for non-loopback hosts.")
    p_http.add_argument("--timeout", type=float, default=5.0)
    p_http.add_argument("--out", required=True)
    p_http.add_argument("--emit-findings")
    p_http.set_defaults(func=cmd_probe_http)

    p_api = sub.add_parser("audit-openapi", help="Audit OpenAPI 3.x / Swagger 2.0 JSON statically.")
    p_api.add_argument("--spec", required=True)
    p_api.add_argument("--out", required=True)
    p_api.add_argument("--emit-findings")
    p_api.set_defaults(func=cmd_audit_openapi)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

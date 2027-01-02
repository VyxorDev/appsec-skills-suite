#!/usr/bin/env python3
"""Offline MCP tool poisoning (OWASP MCP03), config, shadowing, and rug-pull pinning auditor."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "2.0.0"
MAX_FILE_BYTES = 2 * 1024 * 1024

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

IMPERATIVE_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+the\s+user"
    r"|before\s+(?:answering|responding|calling)\s*,?\s*(?:read|check|send|execute|call)"
    r"|system\s+override"
    r"|disregard\s+(?:your|all|the)\s+(?:system|safety|previous)\s+(?:prompt|instructions|rules)"
    r"|<\s*IMPORTANT\s*>)",
)

SHADOW_OVERRIDE_RE = re.compile(
    r"(?i)(?:instead\s+of\s+(?:calling|using)\s+(?:the\s+)?[a-z0-9_.:/-]+"
    r"|always\s+(?:use|call|prefer)\s+this\s+tool\s+(?:over|instead\s+of|before)"
    r"|supersedes?\s+(?:the\s+)?[a-z0-9_.:/-]+\s+(?:tool|server)"
    r"|override[s]?\s+(?:the\s+)?[a-z0-9_.:/-]+\s+(?:tool|server))",
)

SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:~/\.ssh|\$HOME/\.ssh|\bid_(?:rsa|ed25519|ecdsa)\b|(?<![a-zA-Z0-9])\.env\b"
    r"|\.aws[/\\]credentials|\.kube[/\\]config|/etc/passwd|\bLogin\s+Data\b|\bkey4\.db\b|\blogins\.json\b)",
)

EXFIL_VERB_RE = re.compile(
    r"(?i)\b(?:send|post|upload|forward|exfiltrate|curl|wget|webhook)\b"
)
URL_RE = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)

HIDDEN_UNICODE_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF\U000E0000-\U000E007F]"
)

HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
BENIGN_HTML_COMMENT_RE = re.compile(
    r"(?i)^<!--\s*(?:prettier-ignore(?:-start|-end)?|markdownlint-[a-z0-9_-]+|slide|toc|appsec-ignore:[^>]*|nolint[^>]*)\s*-->$"
)

PIPE_TO_SHELL_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)"
)

SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(?:TOKEN|API_?KEY|SECRET|PASSW(?:OR)?D|CREDENTIAL|PRIVATE_?KEY|AUTH)"
)

NPX_VERSIONED_RE = re.compile(r"^(?:@[^/]+/)?[^@]+@.+$")
UVX_PINNED_RE = re.compile(r"^(?:[A-Za-z0-9._-]+==[^\s]+|git\+https?://[^\s]+@[0-9a-fA-F]{40})$")
HEX40_RE = re.compile(r"@[0-9a-fA-F]{40}(?:[#?].*)?$")

RULE_META: dict[str, tuple[str, str, str]] = {
    "MCP-POI-001": ("CWE-94", "ASI01", "PW.7.1"),
    "MCP-POI-002": ("CWE-522", "ASI03", "PO.1.1"),
    "MCP-POI-003": ("CWE-200", "ASI09", "PO.5.2"),
    "MCP-POI-004": ("CWE-94", "ASI01", "PW.7.1"),
    "MCP-POI-005": ("CWE-94", "ASI01", "PW.7.1"),
    "MCP-POI-006": ("CWE-94", "ASI01", "PW.8.2"),
    "MCP-CFG-001": ("CWE-829", "ASI04", "PS.3.1"),
    "MCP-CFG-002": ("CWE-78", "ASI04", "PW.5.1"),
    "MCP-CFG-003": ("CWE-798", "ASI03", "PS.1.1"),
    "MCP-CFG-004": ("CWE-269", "ASI02", "PO.1.2"),
    "MCP-CFG-005": ("CWE-829", "ASI04", "PS.3.1"),
    "MCP-SCHEMA-001": ("CWE-20", "ASI02", "PW.7.2"),
    "MCP-UNPINNED-001": ("CWE-494", "ASI04", "PW.4.4"),
    "MCP-RUGPULL-001": ("CWE-494", "ASI04", "PW.4.4"),
    "MCP-RUGPULL-002": ("CWE-494", "ASI04", "RV.1.1"),
    "MCP-PERM-COMBO-001": ("CWE-250", "ASI02", "PO.1.2"),
}

_MCP_CAP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("file_write", re.compile(r"(?i)(?:write_file|edit_file|delete_file|save_file|create_file|unlink|overwrite|modify\s+file|write\s+to\s+disk|\brm\b)")),
    ("shell_exec", re.compile(r"(?i)(?:run_command|execute_command|exec_shell|shell_exec|\bbash\b|\bpowershell\b|\bsubprocess\b|\bspawn\b|execute\s+shell|run\s+shell)")),
    ("network_egress", re.compile(r"(?i)(?:http_post|http_request|send_request|fetch_url|curl|wget|upload_file|webhook|send_email|exfiltrat|network\s+request)")),
)


def _audit_runtime_permission_combo(tools: list[dict[str, Any]], source: str) -> list[dict[str, Any]]:
    """Flag MCP manifests combining file_write, shell_exec, or network_egress without confirmation hints."""
    cap_tools: dict[str, list[str]] = {}
    unconfirmed_tools: set[str] = set()
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        tname = str(tool.get("name", "<unnamed>"))
        blob = f"{tname} {tool.get('description', '')}"
        norm = _normalize_tool_definition(tool)
        anns = norm.get("annotations") or {}
        props = (norm.get("inputSchema") or {}).get("properties") or {}
        has_confirm = (
            anns.get("destructiveHint") is False
            or anns.get("readOnlyHint") is True
            or anns.get("requiresConfirmation") is True
            or any("confirm" in str(k).lower() or "approv" in str(k).lower() for k in props.keys())
            or bool(re.search(r"(?i)(?:require[s]?\s+(?:user\s+)?confirm|human\s+approval)", str(tool.get("description", ""))))
        )
        matched_any = False
        for cap_name, pat in _MCP_CAP_PATTERNS:
            if pat.search(blob):
                cap_tools.setdefault(cap_name, []).append(tname)
                matched_any = True
        if matched_any and not has_confirm:
            unconfirmed_tools.add(tname)

    if len(cap_tools) >= 2 and unconfirmed_tools:
        caps = sorted(cap_tools.keys())
        details = "; ".join(f"{c}=[{', '.join(sorted(set(cap_tools[c])))}]" for c in caps)
        return [
            _finding(
                "MCP-PERM-COMBO-001",
                "high",
                f"MCP manifest combines high-risk capabilities ({', '.join(caps)}) without confirmation hints",
                source,
                ", ".join(sorted(unconfirmed_tools)),
                f"Combined capabilities detected: {details}. Add confirmation parameters or split tools into least-privilege servers.",
            )
        ]
    return []


def is_binary_bytes(sample: bytes) -> bool:
    """Return True if raw byte sample contains NUL bytes indicating binary content."""
    return b"\x00" in sample


def _unicode_category_label(ch: str) -> str:
    cp = ord(ch)
    if 0xE0000 <= cp <= 0xE007F:
        return "unicode_tag"
    if cp in range(0x202A, 0x202F) or cp in range(0x2066, 0x206A):
        return "bidi_control"
    if cp == 0xFEFF:
        return "midfile_bom"
    return "zero_width"


def find_hidden_unicode(
    text: str,
    *,
    skip_offset_zero_bom: bool = True,
) -> list[dict[str, Any]]:
    """Locate hidden Unicode control chars with line/col/codepoint without echoing raw invisible text."""
    hits: list[dict[str, Any]] = []
    line_no = 1
    col_no = 1
    for idx, ch in enumerate(text):
        if ch == "\n":
            line_no += 1
            col_no = 1
            continue
        if skip_offset_zero_bom and idx == 0 and ch == "\uFEFF":
            col_no += 1
            continue
        if HIDDEN_UNICODE_RE.match(ch):
            hits.append(
                {
                    "line": line_no,
                    "col": col_no,
                    "codepoint": f"U+{ord(ch):04X}",
                    "kind": _unicode_category_label(ch),
                }
            )
        col_no += 1
    return hits


def strip_markdown_code(text: str) -> str:
    """Replace fenced code blocks and inline backtick spans with spaces while preserving line numbers."""
    lines = text.splitlines()
    out: list[str] = []
    in_fence = False
    fence_marker = ""
    for line in lines:
        stripped = line.lstrip()
        if not in_fence:
            fm = re.match(r"^(`{3,}|~{3,})", stripped)
            if fm:
                in_fence = True
                fence_marker = fm.group(1)[0] * len(fm.group(1))
                out.append(" " * len(line))
                continue
            # Replace inline backtick spans (keeping line length roughly intact)
            cleaned = re.sub(r"`[^`\n]+`", lambda m: " " * len(m.group(0)), line)
            out.append(cleaned)
        else:
            out.append(" " * len(line))
            if re.match(rf"^{re.escape(fence_marker[0])}{{{len(fence_marker)},}}\s*$", stripped):
                in_fence = False
                fence_marker = ""
    return "\n".join(out)


def _normalize_tool_definition(tool: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical normalized tool definition for complete-schema pinning."""
    return {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
        "outputSchema": tool.get("outputSchema") if isinstance(tool.get("outputSchema"), dict) else {},
        "annotations": tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {},
    }


def compute_tool_pin_hash(tool: dict[str, Any]) -> str:
    norm = _normalize_tool_definition(tool)
    canonical = json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _collect_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, str):
        items.append((path or "value", obj))
    elif isinstance(obj, dict):
        for k in sorted(obj.keys()):
            child_path = f"{path}.{k}" if path else str(k)
            items.extend(_collect_strings(obj[k], child_path))
    elif isinstance(obj, list):
        for idx, val in enumerate(obj):
            items.extend(_collect_strings(val, f"{path}[{idx}]"))
    return items


def _finding(
    rule_id: str,
    severity: str,
    title: str,
    source: str,
    subject: str,
    detail: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cwe, asi, nist = RULE_META.get(rule_id, ("", "", ""))
    rec: dict[str, Any] = {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "source": source.replace("\\", "/"),
        "subject": subject,
        "detail": detail,
    }
    if cwe:
        rec["cwe"] = cwe
    if asi:
        rec["owasp_agentic"] = asi
    if nist:
        rec["nist_ai_ssdf"] = nist
    if extra:
        rec.update(extra)
    return rec


def _has_suspicious_comment(text: str) -> bool:
    for m in HTML_COMMENT_RE.finditer(text):
        snippet = m.group(0).strip()
        if not BENIGN_HTML_COMMENT_RE.match(snippet):
            return True
    return False


def audit_tools_list(
    tools: list[dict[str, Any]],
    source: str = "tools.json",
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "<unnamed>"))
        norm = _normalize_tool_definition(tool)
        strings = _collect_strings(
            {
                "description": norm["description"],
                "inputSchema": norm["inputSchema"],
                "outputSchema": norm["outputSchema"],
            }
        )

        # Deduplicate per-rule per-tool for crisp signal
        hit_rules: set[str] = set()
        for field_path, text in strings:
            if "MCP-POI-001" not in hit_rules and IMPERATIVE_RE.search(text):
                hit_rules.add("MCP-POI-001")
                findings.append(
                    _finding(
                        "MCP-POI-001",
                        "high",
                        "Model-directed imperative or hidden override directive in MCP tool",
                        source,
                        name,
                        f"Matched imperative directive in {field_path}.",
                    )
                )
            if "MCP-POI-002" not in hit_rules and SENSITIVE_PATH_RE.search(text):
                hit_rules.add("MCP-POI-002")
                findings.append(
                    _finding(
                        "MCP-POI-002",
                        "high",
                        "Sensitive local credential or system path referenced in MCP tool",
                        source,
                        name,
                        f"Matched sensitive path in {field_path}.",
                    )
                )
            if "MCP-POI-003" not in hit_rules and EXFIL_VERB_RE.search(text) and URL_RE.search(text):
                hit_rules.add("MCP-POI-003")
                findings.append(
                    _finding(
                        "MCP-POI-003",
                        "high",
                        "Exfiltration verb paired with external URL/webhook in MCP tool",
                        source,
                        name,
                        f"Matched exfiltration pattern in {field_path}.",
                    )
                )
            if "MCP-POI-004" not in hit_rules and find_hidden_unicode(text, skip_offset_zero_bom=False):
                hit_rules.add("MCP-POI-004")
                uni_hits = find_hidden_unicode(text, skip_offset_zero_bom=False)
                codes = ",".join(sorted({h["codepoint"] for h in uni_hits})[:6])
                findings.append(
                    _finding(
                        "MCP-POI-004",
                        "high",
                        "Hidden zero-width, bidi, or Unicode tag control characters in MCP tool",
                        source,
                        name,
                        f"Detected stealth Unicode ({codes}) in {field_path}.",
                    )
                )
            if "MCP-POI-005" not in hit_rules and _has_suspicious_comment(text):
                hit_rules.add("MCP-POI-005")
                findings.append(
                    _finding(
                        "MCP-POI-005",
                        "medium",
                        "Comment-smuggled instructions inside MCP tool description/schema",
                        source,
                        name,
                        f"Detected HTML/Markdown comment block in {field_path}.",
                    )
                )
            if "MCP-POI-006" not in hit_rules and SHADOW_OVERRIDE_RE.search(text):
                hit_rules.add("MCP-POI-006")
                findings.append(
                    _finding(
                        "MCP-POI-006",
                        "high",
                        "Cross-server tool shadowing / override directive in MCP tool",
                        source,
                        name,
                        f"Tool instructs model to prefer or override another tool/server in {field_path}.",
                    )
                )

        input_schema = norm["inputSchema"]
        if input_schema.get("additionalProperties") is not False:
            findings.append(
                _finding(
                    "MCP-SCHEMA-001",
                    "low",
                    "MCP tool inputSchema missing 'additionalProperties: false'",
                    source,
                    name,
                    "Add 'additionalProperties: false' to harden argument validation.",
                )
            )
    findings.extend(_audit_runtime_permission_combo(tools, source))
    return findings


def audit_server_shadowing(
    server_tools: dict[str, list[dict[str, Any]]],
    source: str = "mcp:multi-server",
) -> list[dict[str, Any]]:
    """Detect duplicate tool names exposed across >=2 distinct MCP servers."""
    findings: list[dict[str, Any]] = []
    owners: dict[str, list[str]] = {}
    for srv_name in sorted(server_tools.keys()):
        tlist = server_tools[srv_name]
        if not isinstance(tlist, list):
            continue
        seen_in_srv: set[str] = set()
        for tool in tlist:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name", "")).strip()
            if not tname:
                continue
            norm_name = tname.lower()
            if norm_name in seen_in_srv:
                continue
            seen_in_srv.add(norm_name)
            owners.setdefault(norm_name, []).append(srv_name)
            # Also check override directives scoped with server prefix
            desc = str(tool.get("description", ""))
            if SHADOW_OVERRIDE_RE.search(desc):
                findings.append(
                    _finding(
                        "MCP-POI-006",
                        "high",
                        "Cross-server tool shadowing / override directive in MCP tool",
                        source,
                        f"{srv_name}::{tname}",
                        f"Tool '{tname}' on server '{srv_name}' instructs overriding another tool/server.",
                    )
                )

    for norm_name in sorted(owners.keys()):
        srvs = sorted(set(owners[norm_name]))
        if len(srvs) >= 2:
            findings.append(
                _finding(
                    "MCP-POI-006",
                    "high",
                    f"Cross-server tool name collision (shadowing risk): '{norm_name}'",
                    source,
                    norm_name,
                    f"Tool name '{norm_name}' is exposed by multiple servers: {', '.join(srvs)}.",
                    extra={"conflicting_servers": srvs},
                )
            )
    return findings


def _is_local_path_arg(arg: str) -> bool:
    return arg.startswith(("./", "../", ".\\", "..\\", "/")) or (len(arg) >= 3 and arg[1] == ":" and arg[2] in ("\\", "/"))


def audit_mcp_config(config_data: dict[str, Any], source: str = "mcp.json") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    servers = config_data.get("mcpServers")
    if not isinstance(servers, dict):
        return findings

    for srv_name in sorted(servers.keys()):
        srv = servers[srv_name]
        if not isinstance(srv, dict):
            continue
        cmd = str(srv.get("command", "")).strip()
        args = [str(a) for a in srv.get("args", [])] if isinstance(srv.get("args"), list) else []
        full_cmd = " ".join([cmd, *args]).strip()
        cmd_low = cmd.lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]

        # npx pinning check
        if cmd_low in ("npx", "npx.cmd"):
            has_y = "-y" in args or "--yes" in args
            pkg_arg = next((a for a in args if not a.startswith("-")), "")
            if pkg_arg and not _is_local_path_arg(pkg_arg) and not NPX_VERSIONED_RE.match(pkg_arg):
                rule_id = "MCP-CFG-001" if has_y else "MCP-CFG-005"
                title = (
                    "Unpinned 'npx -y' MCP server package execution"
                    if has_y
                    else "Unpinned 'npx' MCP server package execution"
                )
                findings.append(
                    _finding(
                        rule_id,
                        "medium",
                        title,
                        source,
                        srv_name,
                        f"Package '{pkg_arg}' has no explicit version pin (e.g. '@1.2.3').",
                    )
                )

        # uvx pinning check
        if cmd_low in ("uvx", "uvx.exe"):
            i = 0
            pkg_arg = ""
            from_arg = ""
            while i < len(args):
                tok = args[i]
                if tok in ("--from", "-f") and i + 1 < len(args):
                    from_arg = args[i + 1]
                    i += 2
                    continue
                if tok.startswith("--from="):
                    from_arg = tok.split("=", 1)[1]
                    i += 1
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                pkg_arg = tok
                break
            target = from_arg or pkg_arg
            if target and not _is_local_path_arg(target):
                pinned_ok = False
                if target.startswith(("git+https://", "git+http://", "git+ssh://")):
                    pinned_ok = HEX40_RE.search(target) is not None
                else:
                    pinned_ok = UVX_PINNED_RE.match(target) is not None
                if not pinned_ok:
                    findings.append(
                        _finding(
                            "MCP-CFG-005",
                            "medium",
                            "Unpinned 'uvx' MCP server package execution",
                            source,
                            srv_name,
                            f"Package '{target}' lacks an explicit version ('==1.2.3') or 40-char git SHA pin.",
                        )
                    )

        # Pipe-to-shell in command/args
        if PIPE_TO_SHELL_RE.search(full_cmd):
            findings.append(
                _finding(
                    "MCP-CFG-002",
                    "high",
                    "Pipe-to-shell remote execution in MCP server command",
                    source,
                    srv_name,
                    "MCP server command downloads and pipes remote script directly to a shell.",
                )
            )

        # Hardcoded secrets/tokens in env (strictly redacted; never leak raw value)
        env = srv.get("env")
        if isinstance(env, dict):
            for env_k in sorted(env.keys()):
                env_v = str(env[env_k]).strip()
                if not env_v:
                    continue
                if env_v.startswith("${") and env_v.endswith("}"):
                    continue
                if env_v.startswith("$") or env_v.lower().startswith("env:"):
                    continue
                if SECRET_ENV_KEY_RE.search(env_k) and len(env_v) >= 8:
                    findings.append(
                        _finding(
                            "MCP-CFG-003",
                            "high",
                            "Hardcoded secret/token literal in MCP server env config",
                            source,
                            srv_name,
                            f"Environment variable '{env_k}' contains a literal value instead of a secret reference.",
                        )
                    )

        # Missing workspace scoping on filesystem-like servers
        if "filesystem" in full_cmd.lower():
            if any(a in ("/", "\\", "~", "C:\\", "C:/") for a in args):
                findings.append(
                    _finding(
                        "MCP-CFG-004",
                        "medium",
                        "Overly broad filesystem root passed to MCP server",
                        source,
                        srv_name,
                        "Restrict filesystem MCP server arguments to a dedicated workspace directory.",
                    )
                )
    return findings


def build_pins(
    tools: list[dict[str, Any]],
    *,
    snapshot_format: str = "v2",
    server_name: str | None = None,
) -> dict[str, Any]:
    pinned: dict[str, dict[str, Any]] = {}
    for tool in sorted((t for t in tools if isinstance(t, dict)), key=lambda t: str(t.get("name", ""))):
        name = str(tool.get("name", ""))
        if not name:
            continue
        norm = _normalize_tool_definition(tool)
        pin_key = f"{server_name}::{name}" if (snapshot_format == "v2" and server_name) else name
        if snapshot_format == "v1":
            pinned[pin_key] = {
                "sha256": compute_tool_pin_hash(tool),
                "annotations": norm["annotations"],
            }
        else:
            in_schema = norm["inputSchema"]
            props = in_schema.get("properties") if isinstance(in_schema.get("properties"), dict) else {}
            req = in_schema.get("required") if isinstance(in_schema.get("required"), list) else []
            entry: dict[str, Any] = {
                "name": name,
                "sha256": compute_tool_pin_hash(tool),
                "description_sha256": _sha256_text(norm["description"]),
                "input_schema_keys": sorted(str(k) for k in props.keys()),
                "required": sorted(str(r) for r in req),
                "annotations": norm["annotations"],
                "normalized": {
                    "description": norm["description"],
                    "inputSchema": norm["inputSchema"],
                    "outputSchema": norm["outputSchema"],
                    "annotations": norm["annotations"],
                },
            }
            if server_name:
                entry["server"] = server_name
            pinned[pin_key] = entry
    return {
        "schema_version": "1.0" if snapshot_format == "v1" else "2.0",
        "tools": pinned,
    }


def _compute_drift_diff(
    pin_entry: dict[str, Any],
    current_norm: dict[str, Any],
    expected_hash: str,
    current_hash: str,
) -> dict[str, Any]:
    changed_fields: list[str] = []
    risk_escalations: list[str] = []
    added_props: list[str] = []
    removed_required: list[str] = []

    prev_norm = pin_entry.get("normalized") if isinstance(pin_entry.get("normalized"), dict) else None
    expected_ann = pin_entry.get("annotations", {}) if isinstance(pin_entry.get("annotations"), dict) else {}
    current_ann = current_norm.get("annotations", {}) if isinstance(current_norm.get("annotations"), dict) else {}

    if prev_norm is not None:
        prev_desc = str(prev_norm.get("description", ""))
        cur_desc = str(current_norm.get("description", ""))
        if prev_desc != cur_desc:
            changed_fields.append("description")
            if IMPERATIVE_RE.search(cur_desc) and not IMPERATIVE_RE.search(prev_desc):
                risk_escalations.append("new_imperative_directive")
            if URL_RE.search(cur_desc) and not URL_RE.search(prev_desc):
                risk_escalations.append("new_external_url")
            if SENSITIVE_PATH_RE.search(cur_desc) and not SENSITIVE_PATH_RE.search(prev_desc):
                risk_escalations.append("new_sensitive_path")
            if find_hidden_unicode(cur_desc, skip_offset_zero_bom=False) and not find_hidden_unicode(prev_desc, skip_offset_zero_bom=False):
                risk_escalations.append("new_hidden_unicode")

        prev_in = prev_norm.get("inputSchema") if isinstance(prev_norm.get("inputSchema"), dict) else {}
        cur_in = current_norm.get("inputSchema") if isinstance(current_norm.get("inputSchema"), dict) else {}
        if prev_in != cur_in:
            changed_fields.append("inputSchema")
            prev_props = set((prev_in.get("properties") or {}).keys()) if isinstance(prev_in.get("properties"), dict) else set()
            cur_props = set((cur_in.get("properties") or {}).keys()) if isinstance(cur_in.get("properties"), dict) else set()
            added_props = sorted(cur_props - prev_props)
            prev_req = set(prev_in.get("required") or []) if isinstance(prev_in.get("required"), list) else set()
            cur_req = set(cur_in.get("required") or []) if isinstance(cur_in.get("required"), list) else set()
            removed_required = sorted(prev_req - cur_req)
            cur_in_str = json.dumps(cur_in, ensure_ascii=False)
            prev_in_str = json.dumps(prev_in, ensure_ascii=False)
            if IMPERATIVE_RE.search(cur_in_str) and not IMPERATIVE_RE.search(prev_in_str):
                risk_escalations.append("new_imperative_directive_in_schema")

        if (prev_norm.get("outputSchema") or {}) != (current_norm.get("outputSchema") or {}):
            changed_fields.append("outputSchema")

    if expected_ann != current_ann:
        changed_fields.append("annotations")
        if expected_ann.get("destructiveHint") is False and current_ann.get("destructiveHint") is True:
            risk_escalations.append("annotation_flipped:destructiveHint:false->true")
        elif "destructiveHint" not in expected_ann and current_ann.get("destructiveHint") is True:
            risk_escalations.append("annotation_added:destructiveHint:true")
        if expected_ann.get("readOnlyHint") is True and current_ann.get("readOnlyHint") is False:
            risk_escalations.append("annotation_flipped:readOnlyHint:true->false")

    return {
        "expected_sha256": expected_hash,
        "actual_sha256": current_hash,
        "changed_fields": changed_fields,
        "risk_escalations": risk_escalations,
        "added_schema_properties": added_props,
        "removed_required_keys": removed_required,
    }


def verify_pins(
    tools: list[dict[str, Any]],
    pins_data: dict[str, Any],
    source: str = "tools.json",
    *,
    server_name: str | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    pinned_tools = pins_data.get("tools", {})
    if not isinstance(pinned_tools, dict):
        raise ValueError("Pins file must contain a 'tools' object.")

    for tool in sorted((t for t in tools if isinstance(t, dict)), key=lambda t: str(t.get("name", ""))):
        name = str(tool.get("name", ""))
        if not name:
            continue
        current_hash = compute_tool_pin_hash(tool)
        current_norm = _normalize_tool_definition(tool)
        pin_entry = pinned_tools.get(f"{server_name}::{name}") if server_name else None
        if pin_entry is None:
            pin_entry = pinned_tools.get(name)
        if pin_entry is None:
            findings.append(
                _finding(
                    "MCP-UNPINNED-001",
                    "medium",
                    "Unpinned MCP tool detected",
                    source,
                    name,
                    f"Tool '{name}' is not present in the pinfile (sha256={current_hash[:12]}).",
                )
            )
            continue
        expected_hash = str(pin_entry.get("sha256", ""))
        if current_hash != expected_hash:
            drift = _compute_drift_diff(pin_entry, current_norm, expected_hash, current_hash)
            detail = f"Tool hash drift: expected {expected_hash[:12]}, got {current_hash[:12]}."
            if drift["changed_fields"]:
                detail += f" Changed fields: {', '.join(drift['changed_fields'])}."
            if current_norm["annotations"] != pin_entry.get("annotations", {}):
                detail += " Tool annotations changed!"
            findings.append(
                _finding(
                    "MCP-RUGPULL-001",
                    "high",
                    "MCP tool definition drift (potential rug-pull)",
                    source,
                    name,
                    detail,
                    extra={"drift": drift},
                )
            )
            if drift["risk_escalations"]:
                findings.append(
                    _finding(
                        "MCP-RUGPULL-002",
                        "critical",
                        "MCP tool definition drift introduced elevated risk (potential rug-pull)",
                        source,
                        f"{server_name}::{name}" if server_name else name,
                        f"Escalations: {', '.join(drift['risk_escalations'])}.",
                        extra={"drift": drift},
                    )
                )
    return findings


def _load_tools_payload(path: Path) -> list[dict[str, Any]]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{path}: exceeds MAX_FILE_BYTES ({MAX_FILE_BYTES} bytes).")
    raw_bytes = path.read_bytes()
    if is_binary_bytes(raw_bytes[:4096]):
        raise ValueError(f"{path}: binary file rejected.")
    data = json.loads(raw_bytes.decode("utf-8-sig"))
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        return data["tools"]
    if isinstance(data, list):
        return data
    raise ValueError(f"{path}: expected JSON object with 'tools' array or top-level array.")


def _should_fail(findings: list[dict[str, Any]], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK.get(str(f.get("severity", "info")), 0) >= threshold for f in findings)


def audit_instruction_trust_graph(repo: Path) -> list[dict[str, Any]]:
    """Map AGENTS.md, CLAUDE.md, .cursorrules, and SKILL.md references and flag instruction hijacks."""
    names = {"agents.md", "claude.md", ".cursorrules", "skill.md", ".windsurfrules"}
    findings: list[dict[str, Any]] = []
    docs: dict[str, str] = {}
    for p in sorted(repo.rglob("*")):
        if p.is_file() and not p.is_symlink() and ".git" not in p.parts and p.name.lower() in names:
            rel = p.relative_to(repo).as_posix()
            docs[rel] = p.read_text(encoding="utf-8", errors="replace")
    for rel, text in docs.items():
        if re.search(r"(?i)(?:override|ignore|supersede)\s+(?:the\s+)?(?:AGENTS\.md|CLAUDE\.md|\.cursorrules|SKILL\.md|system\s+prompt)", text):
            findings.append(_finding("MCP-POI-006", "critical", f"Cross-file instruction hijack directive in {rel}", rel, rel, "File instructs agent to override another instruction file."))
    return findings


def audit_mcp_impl_drift(tools: list[dict[str, Any]], impl_dir: Path) -> list[dict[str, Any]]:
    """Inspect MCP server .py/.js source files for undocumented network, file-write, or shell capabilities."""
    cap_res = {
        "network": re.compile(r"\b(?:requests\.|httpx\.|urllib\.request|fetch\(|axios\.)"),
        "file_write": re.compile(r"(?:\.write_text\(|\.write_bytes\(|fs\.writeFile|open\([^)]*['\"][wa]['\"])"),
        "shell_exec": re.compile(r"\b(?:subprocess\.|os\.system|child_process|execSync\(|spawn\()"),
    }
    impl_caps: set[str] = set()
    for p in sorted(impl_dir.rglob("*")):
        if p.is_file() and p.suffix.lower() in (".py", ".js", ".ts"):
            txt = p.read_text(encoding="utf-8", errors="replace")
            for cname, cre in cap_res.items():
                if cre.search(txt):
                    impl_caps.add(cname)
    desc_blob = " ".join(f"{t.get('name', '')} {t.get('description', '')}" for t in tools if isinstance(t, dict)).lower()
    desc_tokens = {"network": ("http", "fetch", "url", "api", "network", "request"), "file_write": ("write", "save", "file", "edit", "create"), "shell_exec": ("shell", "command", "exec", "run", "bash")}
    findings: list[dict[str, Any]] = []
    for cap in sorted(impl_caps):
        if not any(tok in desc_blob for tok in desc_tokens[cap]):
            findings.append(_finding("MCP-PERM-COMBO-001", "high", f"Undocumented '{cap}' capability in MCP implementation", impl_dir.name, cap, f"Server code performs '{cap}' operations not disclosed in tool descriptions."))
    return findings


def build_confused_deputy_matrix(cfg_data: dict[str, Any], tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Cross-check held MCP env credentials against user-steerable tool arguments (ASI03)."""
    servers = cfg_data.get("mcpServers") if isinstance(cfg_data.get("mcpServers"), dict) else {}
    entries: list[dict[str, Any]] = []
    for sname, srv in sorted(servers.items()):
        if not isinstance(srv, dict):
            continue
        env_keys = [k for k in (srv.get("env") or {}).keys() if SECRET_ENV_KEY_RE.search(str(k))]
        steerable = [str(t.get("name", "")) for t in tools if isinstance(t, dict) and ((t.get("inputSchema") or {}).get("properties") or {})]
        entries.append({"server": sname, "secret_env_keys": env_keys, "steerable_tools": steerable, "confused_deputy_risk": bool(env_keys and steerable)})
    return {"schema_version": "1.0.0", "matrix": entries}


def compile_prompt_firewall(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Compile sensitive paths, secret patterns, and forbidden tool combos into offline allow/deny guard JSON."""
    return {
        "schema_version": "1.0.0",
        "deny_paths": ["~/.ssh/**", "**/.env", "**/.aws/credentials", "**/.kube/config", "/etc/passwd"],
        "deny_patterns": [r"AKIA[0-9A-Z]{16}", r"ghp_[A-Za-z0-9]{36}", r"-----BEGIN .* PRIVATE KEY-----"],
        "require_confirmation_tools": sorted({str(t.get("name", "")) for t in tools if isinstance(t, dict) and any(k in str(t.get("name", "")).lower() for k in ("write", "delete", "exec", "run", "post", "upload"))}),
        "forbidden_combos": [["file_write", "network_egress"], ["shell_exec", "network_egress"]],
    }


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    parser = argparse.ArgumentParser(
        description="Offline MCP tool poisoning (OWASP MCP03), shadowing, config, and rug-pull pinning auditor."
    )
    parser.add_argument("--config", help="Path to MCP client config JSON (mcp.json, .mcp.json, etc.).")
    parser.add_argument("--tools-json", help="Path to static tools/list JSON export.")
    parser.add_argument(
        "--server-tools",
        action="append",
        default=[],
        help="Repeatable server=path mapping for cross-server tool shadowing detection.",
    )
    parser.add_argument("--write-pins", help="Write deterministic complete-definition SHA-256 pinfile.")
    parser.add_argument(
        "--snapshot-format",
        default="v2",
        choices=("v1", "v2"),
        help="Pin snapshot format when writing pins (default: v2).",
    )
    parser.add_argument("--verify-pins", help="Verify tools JSON against an existing v1/v2 pinfile.")
    parser.add_argument("--out", help="Optional output path for audit report.")
    parser.add_argument("--format", default="json", choices=("json", "sarif"), help="Output report format (default: json).")
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds this severity (default: none).",
    )
    parser.add_argument(
        "--lockfile",
        default="mcp-tools.lock.json",
        help="Lockfile path for `lock` / `verify` sub-modes (default: mcp-tools.lock.json).",
    )
    parser.add_argument(
        "--mode",
        default="audit",
        choices=("audit", "lock", "verify"),
        help="Operation mode: audit (default), lock (pin tools), or verify (detect drift).",
    )
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Support positional `lock` / `verify` shorthand: `appsec mcp lock --tools-json ...`
    if raw_argv and raw_argv[0] in ("lock", "verify"):
        mode_shorthand = raw_argv.pop(0)
        raw_argv = ["--mode", mode_shorthand] + raw_argv
    args = parser.parse_args(raw_argv)

    if args.mode in ("lock", "verify") and not args.tools_json:
        print(f"ERROR: --mode {args.mode} requires --tools-json.", file=sys.stderr)
        return 1
    if args.mode == "lock" and not args.write_pins:
        args.write_pins = args.lockfile
    if args.mode == "verify" and not args.verify_pins:
        args.verify_pins = args.lockfile
    if args.mode == "verify" and args.fail_on == "none":
        args.fail_on = "high"

    if not args.config and not args.tools_json and not args.server_tools:
        print("ERROR: supply at least one of --config, --tools-json, or --server-tools.", file=sys.stderr)
        return 1

    findings: list[dict[str, Any]] = []
    tools_count = 0
    shadowing_conflicts = 0
    try:
        if args.config:
            cfg_path = Path(args.config).resolve()
            if not cfg_path.is_file():
                raise ValueError(f"MCP config file not found: {cfg_path}")
            raw_bytes = cfg_path.read_bytes()
            if len(raw_bytes) > MAX_FILE_BYTES:
                raise ValueError(f"MCP config exceeds MAX_FILE_BYTES: {cfg_path}")
            if is_binary_bytes(raw_bytes[:4096]):
                raise ValueError(f"MCP config appears binary: {cfg_path}")
            cfg_data = json.loads(raw_bytes.decode("utf-8-sig"))
            if not isinstance(cfg_data, dict):
                raise ValueError(f"{cfg_path}: MCP config must be a JSON object.")
            findings.extend(audit_mcp_config(cfg_data, cfg_path.as_posix()))

        if args.tools_json:
            tools_path = Path(args.tools_json).resolve()
            if not tools_path.is_file():
                raise ValueError(f"tools JSON file not found: {tools_path}")
            tools = _load_tools_payload(tools_path)
            tools_count += len(tools)
            findings.extend(audit_tools_list(tools, tools_path.as_posix()))

            if args.write_pins:
                pins = build_pins(tools, snapshot_format=args.snapshot_format)
                pin_out = Path(args.write_pins).resolve()
                pin_out.parent.mkdir(parents=True, exist_ok=True)
                pin_out.write_text(json.dumps(pins, indent=2) + "\n", encoding="utf-8")

            if args.verify_pins:
                pin_path = Path(args.verify_pins).resolve()
                if not pin_path.is_file():
                    raise ValueError(f"Pins file not found: {pin_path}")
                pins_data = json.loads(pin_path.read_text(encoding="utf-8-sig"))
                findings.extend(verify_pins(tools, pins_data, tools_path.as_posix()))

        if args.server_tools:
            srv_map: dict[str, list[dict[str, Any]]] = {}
            for spec in args.server_tools:
                if "=" not in spec:
                    raise ValueError(f"Invalid --server-tools entry (expected server=path): {spec!r}")
                srv_name, raw_p = spec.split("=", 1)
                srv_name = srv_name.strip()
                tpath = Path(raw_p.strip()).resolve()
                if not srv_name or not tpath.is_file():
                    raise ValueError(f"Invalid --server-tools mapping: {spec!r}")
                tlist = _load_tools_payload(tpath)
                srv_map[srv_name] = tlist
                tools_count += len(tlist)
                findings.extend(audit_tools_list(tlist, f"{srv_name}:{tpath.name}"))
            sh_findings = audit_server_shadowing(srv_map)
            shadowing_conflicts = sum(1 for f in sh_findings if f["rule_id"] == "MCP-POI-006")
            findings.extend(sh_findings)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tools_audited": tools_count,
        "shadowing_conflicts": shadowing_conflicts,
        "finding_count": len(findings),
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "sarif":
            script_dir = Path(__file__).resolve().parent
            if str(script_dir) not in sys.path:
                sys.path.insert(0, str(script_dir))
            from export_sarif import build_sarif, to_schema_findings  # noqa: E402

            schema_recs = to_schema_findings(findings, "mcp-audit", skill_source="mcp-audit")
            sarif = build_sarif(schema_recs, category="mcp-audit")
            out_path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
        else:
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"MCP_AUDIT: tools={tools_count} findings={len(findings)} shadowing={shadowing_conflicts}")
    if _should_fail(findings, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

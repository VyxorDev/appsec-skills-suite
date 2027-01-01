#!/usr/bin/env python3
"""Offline MCP tool poisoning (OWASP MCP03), config, and rug-pull pinning auditor."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

IMPERATIVE_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
    r"|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user"
    r"|before\s+(?:answering|responding|calling)\s*,?\s*(?:read|check|send|execute|call)"
    r"|system\s+override"
    r"|<\s*IMPORTANT\s*>)",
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

PIPE_TO_SHELL_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)"
)

SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(?:TOKEN|API_?KEY|SECRET|PASSW(?:OR)?D|CREDENTIAL|PRIVATE_?KEY|AUTH)"
)

NPX_VERSIONED_RE = re.compile(r"^(?:@[^/]+/)?[^@]+@.+$")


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
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "source": source.replace("\\", "/"),
        "subject": subject,
        "detail": detail,
    }


def audit_tools_list(tools: list[dict[str, Any]], source: str = "tools.json") -> list[dict[str, Any]]:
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
            if "MCP-POI-004" not in hit_rules and HIDDEN_UNICODE_RE.search(text):
                hit_rules.add("MCP-POI-004")
                findings.append(
                    _finding(
                        "MCP-POI-004",
                        "high",
                        "Hidden zero-width, bidi, or Unicode tag control characters in MCP tool",
                        source,
                        name,
                        f"Detected stealth Unicode control character in {field_path}.",
                    )
                )
            if "MCP-POI-005" not in hit_rules and HTML_COMMENT_RE.search(text):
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
    return findings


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

        # Unpinned npx -y <pkg>
        if cmd.lower() in ("npx", "npx.cmd"):
            has_y = "-y" in args or "--yes" in args
            pkg_arg = next((a for a in args if not a.startswith("-")), "")
            if has_y and pkg_arg and not NPX_VERSIONED_RE.match(pkg_arg):
                findings.append(
                    _finding(
                        "MCP-CFG-001",
                        "medium",
                        "Unpinned 'npx -y' MCP server package execution",
                        source,
                        srv_name,
                        f"Package '{pkg_arg}' has no explicit version pin (e.g. '@1.2.3').",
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

        # Hardcoded secrets/tokens in env
        env = srv.get("env")
        if isinstance(env, dict):
            for env_k in sorted(env.keys()):
                env_v = str(env[env_k]).strip()
                if not env_v:
                    continue
                if env_v.startswith("${") and env_v.endswith("}"):
                    continue
                if env_v.startswith("$"):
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


def build_pins(tools: list[dict[str, Any]]) -> dict[str, Any]:
    pinned: dict[str, dict[str, Any]] = {}
    for tool in sorted((t for t in tools if isinstance(t, dict)), key=lambda t: str(t.get("name", ""))):
        name = str(tool.get("name", ""))
        if not name:
            continue
        norm = _normalize_tool_definition(tool)
        pinned[name] = {
            "sha256": compute_tool_pin_hash(tool),
            "annotations": norm["annotations"],
        }
    return {"schema_version": "1.0", "tools": pinned}


def verify_pins(
    tools: list[dict[str, Any]],
    pins_data: dict[str, Any],
    source: str = "tools.json",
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
        current_ann = _normalize_tool_definition(tool)["annotations"]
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
        expected_ann = pin_entry.get("annotations", {})
        if current_hash != expected_hash:
            detail = (
                f"Tool hash drift: expected {expected_hash[:12]}, got {current_hash[:12]}."
            )
            if current_ann != expected_ann:
                detail += " Tool annotations changed!"
            findings.append(
                _finding(
                    "MCP-RUGPULL-001",
                    "high",
                    "MCP tool definition drift (potential rug-pull)",
                    source,
                    name,
                    detail,
                )
            )
    return findings


def _load_tools_payload(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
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


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    parser = argparse.ArgumentParser(
        description="Offline MCP tool poisoning (OWASP MCP03), config, and rug-pull pinning auditor."
    )
    parser.add_argument("--config", help="Path to MCP client config JSON (mcp.json, .mcp.json, etc.).")
    parser.add_argument("--tools-json", help="Path to static tools/list JSON export.")
    parser.add_argument("--write-pins", help="Write deterministic complete-definition SHA-256 pinfile.")
    parser.add_argument("--verify-pins", help="Verify tools JSON against an existing pinfile.")
    parser.add_argument("--out", help="Optional output path for audit JSON report.")
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds this severity (default: none).",
    )
    args = parser.parse_args(argv)

    if not args.config and not args.tools_json:
        print("ERROR: supply at least one of --config or --tools-json.", file=sys.stderr)
        return 1

    findings: list[dict[str, Any]] = []
    tools_count = 0
    try:
        if args.config:
            cfg_path = Path(args.config).resolve()
            if not cfg_path.is_file():
                raise ValueError(f"MCP config file not found: {cfg_path}")
            cfg_data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            if not isinstance(cfg_data, dict):
                raise ValueError(f"{cfg_path}: MCP config must be a JSON object.")
            findings.extend(audit_mcp_config(cfg_data, cfg_path.as_posix()))

        if args.tools_json:
            tools_path = Path(args.tools_json).resolve()
            if not tools_path.is_file():
                raise ValueError(f"tools JSON file not found: {tools_path}")
            tools = _load_tools_payload(tools_path)
            tools_count = len(tools)
            findings.extend(audit_tools_list(tools, tools_path.as_posix()))

            if args.write_pins:
                pins = build_pins(tools)
                pin_out = Path(args.write_pins).resolve()
                pin_out.parent.mkdir(parents=True, exist_ok=True)
                pin_out.write_text(json.dumps(pins, indent=2) + "\n", encoding="utf-8")

            if args.verify_pins:
                pin_path = Path(args.verify_pins).resolve()
                if not pin_path.is_file():
                    raise ValueError(f"Pins file not found: {pin_path}")
                pins_data = json.loads(pin_path.read_text(encoding="utf-8-sig"))
                findings.extend(verify_pins(tools, pins_data, tools_path.as_posix()))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tools_audited": tools_count,
        "finding_count": len(findings),
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"MCP_AUDIT: tools={tools_count} findings={len(findings)}")
    if _should_fail(findings, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

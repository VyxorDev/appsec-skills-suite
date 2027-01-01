#!/usr/bin/env python3
"""Zero-dependency stdio Model Context Protocol (MCP) server for appsec-skills-suite."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from scan_rules import (  # noqa: E402
    _collect_files,
    _compute_diff_changed_lines,
    _load_baseline_fps,
    _load_rule_packs,
    scan_repo,
)
from validate_finding import DEFAULT_SCHEMA_PATH, load_json, validate_finding  # noqa: E402
from validate_skill import parse_frontmatter  # noqa: E402

SERVER_NAME = "appsec-skills-suite"
SERVER_VERSION = "2.2.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2024-11-05")

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

REPO_ROOT = SCRIPT_DIR.parent
SKILLS_DIR = REPO_ROOT / "skills"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "list_skills",
        "description": "List all suite skills with name, description, version, and relative path.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
        },
    },
    {
        "name": "get_skill_playbook",
        "description": "Read the SKILL.md playbook for a valid suite skill name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "skill_name": {
                    "type": "string",
                    "description": "Exact skill directory name (e.g. 'full-hunt', 'audit-worktree').",
                }
            },
            "required": ["skill_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_snippet",
        "description": "Scan an in-memory code snippet with rule packs without mutating any user directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Source code or document text to scan."},
                "filename": {
                    "type": "string",
                    "description": "Logical filename with extension (e.g. 'app.py', 'SKILL.md').",
                },
                "packs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of rule pack names. Defaults to all packs.",
                },
            },
            "required": ["code", "filename"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_directory",
        "description": "Scan a target directory using rule packs with optional baseline, diff_ref, and include_tests.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Directory path to scan."},
                "packs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of rule pack names. Defaults to all packs.",
                },
                "baseline": {"type": "string", "description": "Optional baseline JSON path."},
                "diff_ref": {"type": "string", "description": "Optional git ref for diff scoping."},
                "include_tests": {"type": "boolean", "description": "Include test files when true."},
            },
            "required": ["target_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "validate_finding",
        "description": "Validate a finding object against shared/finding-schema.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding": {"type": "object", "description": "Finding JSON record to validate."}
            },
            "required": ["finding"],
            "additionalProperties": False,
        },
    },
]


def _log(msg: str) -> None:
    print(f"[{SERVER_NAME}] {msg}", file=sys.stderr, flush=True)


def _send(payload: dict[str, Any]) -> None:
    line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _tool_result(text: str, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _tool_json(data: Any, is_error: bool = False) -> dict[str, Any]:
    return _tool_result(json.dumps(data, indent=2), is_error=is_error)


def _discover_skills() -> dict[str, Path]:
    if not SKILLS_DIR.is_dir():
        return {}
    mapping: dict[str, Path] = {}
    for skill_md in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        if skill_md.is_file():
            mapping[skill_md.parent.name] = skill_md
    return mapping


def _handle_list_skills(arguments: dict[str, Any]) -> dict[str, Any]:
    if arguments:
        return _tool_json({"error": "list_skills accepts no arguments."}, is_error=True)
    skills_map = _discover_skills()
    items: list[dict[str, str]] = []
    for name, skill_md in skills_map.items():
        lines = skill_md.read_text(encoding="utf-8", errors="replace").splitlines()
        fm, _, _ = parse_frontmatter(lines)
        meta = fm.get("metadata") if isinstance(fm.get("metadata"), dict) else {}
        items.append(
            {
                "name": name,
                "description": str(fm.get("description", "")),
                "version": str(meta.get("version", "")),
                "path": f"skills/{name}/SKILL.md",
            }
        )
    return _tool_json({"skills": items, "count": len(items)})


def _handle_get_skill_playbook(arguments: dict[str, Any]) -> dict[str, Any]:
    skill_name = arguments.get("skill_name")
    extra_keys = set(arguments.keys()) - {"skill_name"}
    if extra_keys or not isinstance(skill_name, str) or not skill_name.strip():
        return _tool_json(
            {"error": "get_skill_playbook requires a single string argument 'skill_name'."},
            is_error=True,
        )
    cleaned = skill_name.strip()
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        return _tool_json(
            {"error": f"Invalid skill_name (path traversal rejected): {cleaned!r}"},
            is_error=True,
        )
    skills_map = _discover_skills()
    skill_md = skills_map.get(cleaned)
    if skill_md is None:
        return _tool_json(
            {"error": f"Unknown skill_name: {cleaned!r}", "available": sorted(skills_map.keys())},
            is_error=True,
        )
    return _tool_result(skill_md.read_text(encoding="utf-8"), is_error=False)


def _normalize_packs_arg(packs: Any) -> str:
    if packs is None:
        return "auto"
    if not isinstance(packs, list) or not all(isinstance(p, str) and p.strip() for p in packs):
        raise ValueError("'packs' must be an array of non-empty strings.")
    return ",".join(p.strip() for p in packs) if packs else "auto"


def _handle_scan_snippet(arguments: dict[str, Any]) -> dict[str, Any]:
    allowed_keys = {"code", "filename", "packs"}
    if set(arguments.keys()) - allowed_keys:
        return _tool_json(
            {"error": f"Unexpected arguments: {sorted(set(arguments.keys()) - allowed_keys)}"},
            is_error=True,
        )
    code = arguments.get("code")
    filename = arguments.get("filename")
    if not isinstance(code, str) or not isinstance(filename, str) or not filename.strip():
        return _tool_json(
            {"error": "scan_snippet requires string arguments 'code' and 'filename'."},
            is_error=True,
        )
    # Use only the basename to prevent path escapes inside the temp dir.
    safe_name = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not safe_name or safe_name in (".", ".."):
        return _tool_json({"error": f"Invalid filename: {filename!r}"}, is_error=True)

    try:
        packs_arg = _normalize_packs_arg(arguments.get("packs"))
        rules = _load_rule_packs(packs_arg, None)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return _tool_json({"error": str(exc)}, is_error=True)

    with tempfile.TemporaryDirectory(prefix="appsec-mcp-") as tmp:
        tmp_root = Path(tmp).resolve()
        target_file = (tmp_root / safe_name).resolve()
        try:
            target_file.relative_to(tmp_root)
        except ValueError:
            return _tool_json({"error": f"Invalid filename: {filename!r}"}, is_error=True)
        try:
            target_file.write_text(code, encoding="utf-8")
            suppressed_list: list[dict[str, Any]] = []
            candidates, suppressed = scan_repo(
                tmp_root,
                "snippet",
                [safe_name],
                rules,
                set(),
                include_tests=True,
                suppressed_out=suppressed_list,
            )
        finally:
            if target_file.exists():
                target_file.unlink(missing_ok=True)

    return _tool_json(
        {
            "filename": safe_name,
            "packs": packs_arg,
            "rules_loaded": len(rules),
            "candidate_count": len(candidates),
            "suppressed_count": suppressed,
            "suppressed": suppressed_list,
            "findings": candidates,
        }
    )


def _handle_scan_directory(arguments: dict[str, Any]) -> dict[str, Any]:
    allowed_keys = {"target_path", "packs", "baseline", "diff_ref", "include_tests"}
    if set(arguments.keys()) - allowed_keys:
        return _tool_json(
            {"error": f"Unexpected arguments: {sorted(set(arguments.keys()) - allowed_keys)}"},
            is_error=True,
        )
    target_raw = arguments.get("target_path")
    if not isinstance(target_raw, str) or not target_raw.strip():
        return _tool_json({"error": "scan_directory requires string 'target_path'."}, is_error=True)
    include_tests = arguments.get("include_tests", False)
    if not isinstance(include_tests, bool):
        return _tool_json({"error": "'include_tests' must be a boolean."}, is_error=True)
    baseline = arguments.get("baseline")
    if baseline is not None and not isinstance(baseline, str):
        return _tool_json({"error": "'baseline' must be a string path."}, is_error=True)
    diff_ref = arguments.get("diff_ref")
    if diff_ref is not None and not isinstance(diff_ref, str):
        return _tool_json({"error": "'diff_ref' must be a string git ref."}, is_error=True)

    target = Path(target_raw).resolve()
    if not target.is_dir():
        return _tool_json({"error": f"Target directory not found: {target_raw}"}, is_error=True)

    try:
        packs_arg = _normalize_packs_arg(arguments.get("packs"))
        rel_files = _collect_files(target, None)
        baseline_fps = _load_baseline_fps(baseline) if baseline else set()
        diff_lines = _compute_diff_changed_lines(target, diff_ref) if diff_ref else None
        rules = _load_rule_packs(packs_arg, None)
        suppressed_list: list[dict[str, Any]] = []
        candidates, suppressed = scan_repo(
            target,
            target.name,
            rel_files,
            rules,
            set(),
            include_tests=include_tests,
            baseline_fps=baseline_fps,
            diff_lines=diff_lines,
            suppressed_out=suppressed_list,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return _tool_json({"error": str(exc)}, is_error=True)

    return _tool_json(
        {
            "target": target.as_posix(),
            "packs": packs_arg,
            "files_scanned": len(rel_files),
            "rules_loaded": len(rules),
            "candidate_count": len(candidates),
            "suppressed_count": suppressed,
            "suppressed": suppressed_list,
            "findings": candidates,
        }
    )


def _handle_validate_finding(arguments: dict[str, Any]) -> dict[str, Any]:
    if set(arguments.keys()) != {"finding"} or not isinstance(arguments.get("finding"), dict):
        return _tool_json(
            {"error": "validate_finding requires a single object argument 'finding'."},
            is_error=True,
        )
    try:
        schema = load_json(DEFAULT_SCHEMA_PATH)
    except (OSError, json.JSONDecodeError) as exc:
        return _tool_json({"valid": False, "errors": [f"schema load failed: {exc}"]}, is_error=True)

    errors = validate_finding(arguments["finding"], schema, "$")
    return _tool_json({"valid": len(errors) == 0, "errors": errors}, is_error=False)


TOOL_HANDLERS = {
    "list_skills": _handle_list_skills,
    "get_skill_playbook": _handle_get_skill_playbook,
    "scan_snippet": _handle_scan_snippet,
    "scan_directory": _handle_scan_directory,
    "validate_finding": _handle_validate_finding,
}


def handle_request(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        req_id = msg.get("id") if isinstance(msg, dict) else None
        return _error_response(req_id, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC 2.0 request.")

    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _error_response(msg.get("id"), JSONRPC_INVALID_REQUEST, "Missing or invalid 'method'.")

    is_notification = "id" not in msg
    req_id = msg.get("id")
    params = msg.get("params")
    if params is not None and not isinstance(params, dict):
        if is_notification:
            return None
        return _error_response(req_id, JSONRPC_INVALID_PARAMS, "'params' must be an object.")
    params = params or {}

    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if is_notification:
        _log(f"Ignoring unknown notification: {method}")
        return None

    if method == "initialize":
        client_version = params.get("protocolVersion")
        negotiated = (
            client_version
            if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or not tool_name:
            return _error_response(req_id, JSONRPC_INVALID_PARAMS, "tools/call requires string 'name'.")
        if not isinstance(arguments, dict):
            return _error_response(req_id, JSONRPC_INVALID_PARAMS, "tools/call 'arguments' must be an object.")
        handler = TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return _error_response(req_id, JSONRPC_METHOD_NOT_FOUND, f"Unknown tool: {tool_name!r}")
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": handler(arguments)}
        except Exception as exc:  # noqa: BLE001
            _log(f"Tool error in {tool_name}: {exc}")
            return _error_response(req_id, JSONRPC_INTERNAL_ERROR, f"Internal error: {exc}")

    return _error_response(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method!r}")


def main() -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace" if stream is sys.stderr else "strict")
            except (OSError, ValueError):
                pass
    _log(f"Starting {SERVER_NAME} v{SERVER_VERSION} over stdio")
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            _send(_error_response(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc}"))
            continue
        response = handle_request(msg)
        if response is not None:
            _send(response)
    _log("stdin EOF reached; exiting cleanly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

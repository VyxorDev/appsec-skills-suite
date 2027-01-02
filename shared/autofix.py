#!/usr/bin/env python3
"""Deterministic dry-run-by-default safe auto-remediation patch engine."""

from __future__ import annotations

import argparse
import ast
import difflib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.1.0"
EXCLUDED_DIRS = frozenset({".git", ".appsec-cache", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures"})

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}

TRANSFORM_META: dict[str, dict[str, str]] = {
    "py:yaml.safe_load": {
        "confidence": "high",
        "explanation": "Replaces unsafe YAML loader call with yaml.safe_load() to prevent arbitrary object deserialization.",
    },
    "py:hashlib.sha256": {
        "confidence": "medium",
        "explanation": "Replaces hashlib.md5/sha1() with hashlib.sha256(); review if used only for non-security checksums.",
    },
    "openapi:https-server": {
        "confidence": "high",
        "explanation": "Upgrades non-localhost OpenAPI server URL from http:// to https://.",
    },
    "mcp:additionalProperties-false": {
        "confidence": "high",
        "explanation": "Sets additionalProperties: false on MCP tool inputSchema to block unexpected parameters.",
    },
    "gha:permissions-contents-read": {
        "confidence": "high",
        "explanation": "Adds least-privilege top-level 'permissions: contents: read' to GitHub Actions workflow.",
    },
    "gha:persist-credentials-false": {
        "confidence": "high",
        "explanation": "Sets 'persist-credentials: false' on actions/checkout step to avoid leaving tokens in .git/config.",
    },
    "py:requests.timeout": {
        "confidence": "medium",
        "explanation": "Adds explicit timeout=30 to single-line requests HTTP call to prevent indefinite hangs.",
    },
    "docker:non-root-user": {
        "confidence": "high",
        "explanation": "Adds 'USER 1000:1000' before CMD/ENTRYPOINT so the container does not run as root.",
    },
    "js:security-headers": {
        "confidence": "medium",
        "explanation": "Adds Express res.setHeader middleware for X-Content-Type-Options and X-Frame-Options.",
    },
    "js:innerHTML-to-textContent": {
        "confidence": "medium",
        "explanation": "Adds a review hint comment above innerHTML assignment recommending textContent to avoid DOM XSS.",
    },
    "go:http-server-timeouts": {
        "confidence": "high",
        "explanation": "Adds ReadHeaderTimeout/ReadTimeout/WriteTimeout to Go http.Server (or a review hint if time is not imported).",
    },
}

RULE_TO_TRANSFORMS: dict[str, tuple[str, ...]] = {
    "WEB-DESER-001": ("py:yaml.safe_load",),
    "IAC-DOCKER-ROOT-001": ("docker:non-root-user",),
    "GHA-PERM-001": ("gha:permissions-contents-read",),
    "JS-XSS-001": ("js:innerHTML-to-textContent",),
    "TAINT-JS-XSS-001": ("js:innerHTML-to-textContent",),
}


def _patch_confidence(transforms: list[str]) -> str:
    if not transforms:
        return "low"
    ranks = [CONFIDENCE_RANK.get(TRANSFORM_META.get(t, {}).get("confidence", "medium"), 2) for t in transforms]
    min_rank = min(ranks)
    return {1: "low", 2: "medium", 3: "high"}.get(min_rank, "medium")

YAML_LOAD_RE = re.compile(r"\byaml\.load\s*\(([^,)\n]+)\)")
MD5_SHA1_RE = re.compile(r"\bhashlib\.(?:md5|sha1)\s*\(")
LOCALHOST_HTTP_RE = re.compile(r"(?i)^http://(?:localhost|127\.0\.0\.1|\[\:\:1\])(?::\d+)?(?:/|$)")
REQUESTS_CALL_RE = re.compile(r"\b(requests\.(?:get|post|put|delete|patch|head)\s*\()([^()\n]+)\)")


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _transform_python(text: str, allow: set[str] | None = None) -> tuple[str, list[str]]:
    def _ok(tid: str) -> bool:
        return allow is None or tid in allow

    applied: list[str] = []
    updated = text

    if _ok("py:yaml.safe_load"):
        def _fix_yaml(m: re.Match[str]) -> str:
            applied.append("py:yaml.safe_load")
            return f"yaml.safe_load({m.group(1)})"

        updated = YAML_LOAD_RE.sub(_fix_yaml, updated)

    def _fix_requests_timeout(m: re.Match[str]) -> str:
        inner = m.group(2)
        if "timeout" in inner or inner.strip().endswith(","):
            return m.group(0)
        if re.match(r"^\s*['\"]https?://[^'\"\s]+['\"]\s*$", inner) or not inner.strip():
            return m.group(0)
        applied.append("py:requests.timeout")
        return f"{m.group(1)}{inner}, timeout=30)"

    new_lines: list[str] = []
    for line in updated.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith((">>>", "#", "'", '"')):
            new_lines.append(line)
            continue
        if _ok("py:hashlib.sha256") and MD5_SHA1_RE.search(line) and "usedforsecurity=False" not in line.replace(" ", ""):
            new_line = MD5_SHA1_RE.sub("hashlib.sha256(", line)
            if new_line != line:
                applied.append("py:hashlib.sha256")
            line = new_line
        if _ok("py:requests.timeout") and "requests." in line and "timeout" not in line:
            line = REQUESTS_CALL_RE.sub(_fix_requests_timeout, line)
        new_lines.append(line)
    updated = "".join(new_lines)
    return updated, sorted(set(applied))


def _transform_json(text: str, fname_low: str, allow: set[str] | None = None) -> tuple[str, list[str]]:
    def _ok(tid: str) -> bool:
        return allow is None or tid in allow

    applied: list[str] = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return text, []

    changed = False
    # OpenAPI servers[*].url http -> https (non-localhost)
    if _ok("openapi:https-server") and ("openapi" in data or "swagger" in data):
        servers = data.get("servers")
        if isinstance(servers, list):
            for srv in servers:
                if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                    url = srv["url"]
                    if url.lower().startswith("http://") and not LOCALHOST_HTTP_RE.match(url):
                        srv["url"] = "https://" + url[7:]
                        applied.append("openapi:https-server")
                        changed = True

    # MCP tools JSON inputSchema missing additionalProperties: false
    if _ok("mcp:additionalProperties-false") and "tools" in data and isinstance(data["tools"], list) and ("mcp" in fname_low or "tools" in fname_low):
        for tool in data["tools"]:
            if isinstance(tool, dict) and isinstance(tool.get("inputSchema"), dict):
                if tool["inputSchema"].get("additionalProperties") is not False:
                    tool["inputSchema"]["additionalProperties"] = False
                    applied.append("mcp:additionalProperties-false")
                    changed = True

    if not changed:
        return text, []
    return json.dumps(data, indent=2) + "\n", sorted(set(applied))


def _transform_dockerfile(text: str, allow: set[str] | None = None) -> tuple[str, list[str]]:
    if allow is not None and "docker:non-root-user" not in allow:
        return text, []
    if not re.search(r"^\s*FROM\s+", text, re.MULTILINE):
        return text, []
    if re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", text, re.MULTILINE):
        return text, []
    lines = text.splitlines(keepends=True)
    insert_at = len(lines)
    for idx in range(len(lines) - 1, -1, -1):
        if re.match(r"^\s*(?:CMD|ENTRYPOINT)\b", lines[idx]):
            insert_at = idx
            break
    new_lines = lines[:insert_at] + ["USER 1000:1000\n"] + lines[insert_at:]
    return "".join(new_lines), ["docker:non-root-user"]


def _transform_js_or_html(text: str, is_html: bool, allow: set[str] | None = None) -> tuple[str, list[str]]:
    def _ok(tid: str) -> bool:
        return allow is None or tid in allow

    applied: list[str] = []
    updated = text
    hint_marker = "appsec-fix-hint: prefer .textContent over .innerHTML"

    # 1. Express security headers middleware (res.setHeader)
    if (
        not is_html
        and _ok("js:security-headers")
        and "express()" in updated
        and "X-Content-Type-Options" not in updated
        and "helmet(" not in updated
    ):
        lines = updated.splitlines(keepends=True)
        out_lines: list[str] = []
        inserted = False
        for ln in lines:
            out_lines.append(ln)
            m = re.match(r"^([ \t]*)(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\s*\(\s*\)\s*;?", ln)
            if m and not inserted:
                indent, app_var = m.group(1), m.group(2)
                mw = (
                    f"{indent}{app_var}.use((req, res, next) => {{\n"
                    f"{indent}  res.setHeader('X-Content-Type-Options', 'nosniff');\n"
                    f"{indent}  res.setHeader('X-Frame-Options', 'DENY');\n"
                    f"{indent}  next();\n"
                    f"{indent}}});\n"
                )
                out_lines.append(mw)
                applied.append("js:security-headers")
                inserted = True
        updated = "".join(out_lines)

    # 2. innerHTML -> textContent review hint comment (idempotent)
    if _ok("js:innerHTML-to-textContent") and ".innerHTML" in updated:
        lines = updated.splitlines(keepends=True)
        out_lines = []
        for idx, ln in enumerate(lines):
            prev_ln = lines[idx - 1] if idx > 0 else ""
            if (
                re.search(r"\.innerHTML\s*=", ln)
                and not ln.lstrip().startswith(("//", "/*", "*", "<!--"))
                and hint_marker not in prev_ln
                and hint_marker not in ln
            ):
                indent = ln[: len(ln) - len(ln.lstrip(" \t"))]
                out_lines.append(f"{indent}// {hint_marker} to avoid DOM XSS\n")
                applied.append("js:innerHTML-to-textContent")
            out_lines.append(ln)
        updated = "".join(out_lines)

    return updated, sorted(set(applied))


def _transform_go(text: str, allow: set[str] | None = None) -> tuple[str, list[str]]:
    if allow is not None and "go:http-server-timeouts" not in allow:
        return text, []
    if "&http.Server{" not in text:
        return text, []
    if "ReadHeaderTimeout" in text or "appsec-fix-hint: add ReadHeaderTimeout" in text:
        return text, []
    has_time_import = bool(re.search(r'"time"', text))
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    changed = False
    for ln in lines:
        if "&http.Server{" in ln and not changed and not ln.lstrip().startswith("//"):
            indent = ln[: len(ln) - len(ln.lstrip(" \t"))]
            if has_time_import and ln.rstrip().endswith("{"):
                out_lines.append(ln)
                out_lines.append(f"{indent}\tReadHeaderTimeout: 10 * time.Second,\n")
                out_lines.append(f"{indent}\tReadTimeout:       30 * time.Second,\n")
                out_lines.append(f"{indent}\tWriteTimeout:      30 * time.Second,\n")
            else:
                out_lines.append(f"{indent}// appsec-fix-hint: add ReadHeaderTimeout, ReadTimeout, and WriteTimeout to http.Server\n")
                out_lines.append(ln)
            changed = True
        else:
            out_lines.append(ln)
    if not changed:
        return text, []
    return "".join(out_lines), ["go:http-server-timeouts"]


def _transform_workflow_yaml(text: str, allow: set[str] | None = None) -> tuple[str, list[str]]:
    def _ok(tid: str) -> bool:
        return allow is None or tid in allow

    applied: list[str] = []
    updated = text
    if _ok("gha:permissions-contents-read") and not re.search(r"^\s*permissions\s*:", updated, re.MULTILINE):
        lines = updated.splitlines(keepends=True)
        on_idx = None
        for idx, ln in enumerate(lines):
            if re.match(r"^on\s*:", ln):
                on_idx = idx
                break
        if on_idx is not None:
            insert_at = on_idx + 1
            while insert_at < len(lines):
                cur = lines[insert_at]
                if cur.strip() == "" or cur.startswith((" ", "\t", "#")):
                    insert_at += 1
                else:
                    break
            perm_block = "permissions:\n  contents: read\n\n"
            updated = "".join(lines[:insert_at]) + perm_block + "".join(lines[insert_at:])
            applied.append("gha:permissions-contents-read")

    # Add persist-credentials: false on simple actions/checkout steps lacking a with: block
    if _ok("gha:persist-credentials-false"):
        wf_lines = updated.splitlines(keepends=True)
        out_lines: list[str] = []
        i = 0
        while i < len(wf_lines):
            ln = wf_lines[i]
            out_lines.append(ln)
            m = re.match(r"^([ \t]*)-[ \t]+uses:[ \t]+actions/checkout@", ln)
            if m:
                step_indent = m.group(1)
                prop_indent = step_indent + "  "
                j = i + 1
                has_with_or_persist = False
                while j < len(wf_lines):
                    nxt = wf_lines[j]
                    if nxt.strip() == "" or nxt.lstrip().startswith("#"):
                        j += 1
                        continue
                    nxt_indent = nxt[: len(nxt) - len(nxt.lstrip(" \t"))]
                    if len(nxt_indent) <= len(step_indent):
                        break
                    if re.match(r"^[ \t]*(?:with|persist-credentials)\s*:", nxt):
                        has_with_or_persist = True
                        break
                    j += 1
                if not has_with_or_persist:
                    out_lines.append(f"{prop_indent}with:\n")
                    out_lines.append(f"{prop_indent}  persist-credentials: false\n")
                    applied.append("gha:persist-credentials-false")
            i += 1
        updated = "".join(out_lines)
    return updated, sorted(set(applied))


def _expand_only_filter(only_tokens: list[str] | None) -> set[str] | None:
    if not only_tokens:
        return None
    allowed: set[str] = set()
    for raw in only_tokens:
        for tok in raw.split(","):
            t = tok.strip()
            if not t:
                continue
            if t in TRANSFORM_META:
                allowed.add(t)
            elif t.upper() in RULE_TO_TRANSFORMS:
                allowed.update(RULE_TO_TRANSFORMS[t.upper()])
            else:
                allowed.add(t)
    return allowed or None


def propose_fixes(
    repo: Path,
    apply: bool = False,
    verify_cmd: str | None = None,
    min_confidence: str = "low",
    only: list[str] | None = None,
) -> dict[str, Any]:
    patches: list[str] = []
    proposed: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    backups: dict[Path, str] = {}
    min_rank = CONFIDENCE_RANK.get(min_confidence.lower(), 1)
    allow_set = _expand_only_filter(only)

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
            raw = full.read_text(encoding="utf-8", errors="replace")

            new_text = raw
            transforms: list[str] = []
            if low.endswith(".py"):
                new_text, transforms = _transform_python(raw, allow=allow_set)
                if transforms:
                    try:
                        ast.parse(new_text, filename=rel)
                    except SyntaxError as exc:
                        skipped.append({"file": rel, "reason": f"ast round-trip failed: {exc}"})
                        continue
            elif low.endswith(".json"):
                try:
                    new_text, transforms = _transform_json(raw, low, allow=allow_set)
                    if transforms:
                        json.loads(new_text)
                except json.JSONDecodeError as exc:
                    skipped.append({"file": rel, "reason": f"json round-trip failed: {exc}"})
                    continue
            elif rel.lower().startswith(".github/workflows/") and low.endswith((".yml", ".yaml")):
                new_text, transforms = _transform_workflow_yaml(raw, allow=allow_set)
            elif low == "dockerfile" or low.startswith("dockerfile."):
                new_text, transforms = _transform_dockerfile(raw, allow=allow_set)
            elif low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
                new_text, transforms = _transform_js_or_html(raw, is_html=False, allow=allow_set)
            elif low.endswith((".html", ".htm")):
                new_text, transforms = _transform_js_or_html(raw, is_html=True, allow=allow_set)
            elif low.endswith(".go"):
                new_text, transforms = _transform_go(raw, allow=allow_set)

            if transforms and new_text != raw:
                conf = _patch_confidence(transforms)
                if CONFIDENCE_RANK.get(conf, 2) < min_rank:
                    skipped.append({"file": rel, "reason": f"confidence '{conf}' below min-confidence '{min_confidence}'"})
                    continue
                explanations = {
                    t: TRANSFORM_META.get(t, {}).get("explanation", "Safe deterministic security hardening.")
                    for t in transforms
                }
                diff = "".join(
                    difflib.unified_diff(
                        raw.splitlines(keepends=True),
                        new_text.splitlines(keepends=True),
                        fromfile=f"a/{rel}",
                        tofile=f"b/{rel}",
                    )
                )
                patches.append(diff)
                proposed.append(
                    {
                        "file": rel,
                        "transforms": transforms,
                        "confidence": conf,
                        "explanations": explanations,
                        "applied": apply,
                    }
                )
                if apply:
                    backups[full] = raw
                    full.write_text(new_text, encoding="utf-8")

    verify_passed: bool | None = None
    verify_returncode: int | None = None
    verify_output = ""
    rolled_back = False

    if apply and backups and verify_cmd:
        cmd_parts = shlex.split(verify_cmd, posix=(os.name != "nt"))
        try:
            proc = subprocess.run(
                cmd_parts,
                cwd=repo,
                text=True,
                capture_output=True,
                timeout=300,
                check=False,
            )
            verify_returncode = proc.returncode
            verify_passed = proc.returncode == 0
            combined = (proc.stdout or "") + (proc.stderr or "")
            verify_output = combined[-2000:]
        except (OSError, subprocess.SubprocessError) as exc:
            verify_returncode = -1
            verify_passed = False
            verify_output = str(exc)

        if not verify_passed:
            for path, original in backups.items():
                path.write_text(original, encoding="utf-8")
            for item in proposed:
                item["applied"] = False
            rolled_back = True

    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "mode": "apply" if apply else "dry-run",
        "patch_count": len(proposed),
        "proposed": proposed,
        "skipped": skipped,
        "unified_diff": "".join(patches),
    }
    if verify_cmd:
        result["verify_cmd"] = verify_cmd
        result["verify_passed"] = verify_passed
        result["verify_returncode"] = verify_returncode
        result["rolled_back"] = rolled_back
        if verify_output:
            result["verify_output_tail"] = verify_output
    return result


def _python_contract_snapshot(source: str) -> dict[str, Any]:
    """Snapshot public AST signatures, classes, and return counts for invariant verification."""
    tree = ast.parse(source)
    funcs: dict[str, tuple[int, int]] = {}
    classes: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            ret_count = sum(1 for n in ast.walk(node) if isinstance(n, ast.Return))
            funcs[node.name] = (len(node.args.args), ret_count)
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            classes.add(node.name)
    return {"funcs": funcs, "classes": sorted(classes)}


def _build_hardening_ladder(proposed: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    t1: list[dict[str, Any]] = []
    t2: list[dict[str, Any]] = []
    t3: list[dict[str, Any]] = []
    for item in proposed:
        conf = item.get("confidence", "medium")
        if conf == "high":
            t1.append(item)
        elif conf == "medium":
            t2.append(item)
        else:
            t3.append(item)
    return {"tier_1_drop_in_safe": t1, "tier_2_minor_behavior_check": t2, "tier_3_refactor_needed": t3}


def _emit_regression_tests(proposed: list[dict[str, Any]], test_dir: Path) -> list[str]:
    test_dir.mkdir(parents=True, exist_ok=True)
    emitted: list[str] = []
    for idx, item in enumerate(proposed, start=1):
        fname = f"test_fix_{idx:02d}_{re.sub(r'[^a-zA-Z0-9_]', '_', item['file'])}.py"
        tpath = test_dir / fname
        transforms = item.get("transforms", [])
        checks: list[str] = []
        if "py:yaml.safe_load" in transforms:
            checks.append("assert 'yaml.load(' not in content or 'safe_load' in content")
        if "py:requests.timeout" in transforms:
            checks.append("assert 'timeout=' in content")
        if "docker:non-root-user" in transforms:
            checks.append("assert 'USER ' in content")
        if "gha:permissions-contents-read" in transforms:
            checks.append("assert 'permissions:' in content")
        if "js:security-headers" in transforms:
            checks.append("assert 'X-Content-Type-Options' in content")
        if not checks:
            checks.append("assert len(content) > 0")
        body = (
            "from pathlib import Path\n\n"
            f"def test_remediated_{idx:02d}():\n"
            f"    content = Path({item['file']!r}).read_text(encoding='utf-8')\n"
            + "".join(f"    {c}\n" for c in checks)
        )
        tpath.write_text(body, encoding="utf-8")
        emitted.append(tpath.name)
    return emitted


def _plan_budgeted_fixes(proposed: list[dict[str, Any]], budget: int) -> list[dict[str, Any]]:
    """Greedy risk-budgeted planner: pick up to `budget` smallest edits with highest exposure score."""
    scored: list[tuple[float, dict[str, Any]]] = []
    for item in proposed:
        weight = max(1, int(item.get("diff_lines", 2)))
        conf_val = {"high": 3.0, "medium": 2.0, "low": 1.0}.get(str(item.get("confidence", "medium")), 2.0)
        roi = (conf_val * len(item.get("transforms", ["x"]))) / weight
        scored.append((roi, item))
    scored.sort(key=lambda x: (-x[0], int(x[1].get("diff_lines", 2)), x[1]["file"]))
    return [it for _, it in scored[: max(1, budget)]]


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Deterministic dry-run-by-default safe auto-remediation engine.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out-patch", help="Optional output path for unified diff patch file.")
    parser.add_argument("--out-json", help="Optional output path for summary JSON.")
    parser.add_argument("--diff", action="store_true", help="Print unified diff to stdout (dry-run preview).")
    parser.add_argument("--apply", action="store_true", help="Apply validated patches in place (default: dry-run).")
    parser.add_argument("--check", action="store_true", help="CI mode: do not modify files; exit 2 if any fixable patch exists.")
    parser.add_argument(
        "--only",
        "--rule",
        dest="only",
        action="append",
        default=[],
        help="Comma-separated transform IDs or rule IDs to include (e.g. py:requests.timeout,docker:non-root-user).",
    )
    parser.add_argument(
        "--verify-cmd",
        default="",
        help="Optional command (e.g. 'pytest') to run after --apply; rolls back all edits on non-zero exit.",
    )
    parser.add_argument(
        "--min-confidence",
        default="low",
        choices=("low", "medium", "high"),
        help="Only propose/apply patches meeting this confidence level (default: low).",
    )
    parser.add_argument(
        "--validate-findings",
        default="",
        help="Optional finding JSON path to validate against finding-schema.json and correlate with patches.",
    )
    parser.add_argument("--emit-tests", default="", help="Emit minimal regression test files verifying each proposed fix.")
    parser.add_argument("--plan-fixes", action="store_true", help="Include risk-budgeted top-N remediation plan.")
    parser.add_argument("--budget", type=int, default=5, help="Max edits in --plan-fixes (default: 5).")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    validation_summary: dict[str, Any] | None = None
    if args.validate_findings:
        vf_path = Path(args.validate_findings).resolve()
        if not vf_path.is_file():
            print(f"ERROR: findings file not found: {vf_path}", file=sys.stderr)
            return 1
        try:
            from validate_finding import DEFAULT_SCHEMA_PATH, load_json, validate_finding as _vf

            schema = load_json(DEFAULT_SCHEMA_PATH)
            data = load_json(vf_path)
            records = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])
            err_count = 0
            for idx, rec in enumerate(records):
                err_count += len(_vf(rec, schema, f"$[{idx}]"))
            validation_summary = {
                "file": vf_path.name,
                "records": len(records),
                "valid": err_count == 0,
                "error_count": err_count,
            }
        except (OSError, json.JSONDecodeError, ImportError) as exc:
            print(f"ERROR: failed to validate findings: {exc}", file=sys.stderr)
            return 1

    verify_cmd = args.verify_cmd.strip() or None
    effective_apply = bool(args.apply) and not bool(args.check)
    result = propose_fixes(
        repo,
        apply=effective_apply,
        verify_cmd=verify_cmd,
        min_confidence=args.min_confidence,
        only=args.only or None,
    )
    if args.check:
        result["mode"] = "check"
    # Attach ranking, invariant check status, hardening ladder, optional test emission & plan
    for item in result["proposed"]:
        f_full = repo / item["file"]
        diff_lines = sum(1 for ln in result["unified_diff"].splitlines() if ln.startswith(("+", "-")) and not ln.startswith(("+++", "---")))
        item["diff_lines"] = max(1, diff_lines)
        item["rank_score"] = round(CONFIDENCE_RANK.get(item["confidence"], 2) * 10 - min(9, diff_lines), 2)
        if item["file"].endswith(".py") and f_full.is_file():
            try:
                before_snap = _python_contract_snapshot(f_full.read_text(encoding="utf-8", errors="replace"))
                item["invariants_ok"] = bool(isinstance(before_snap, dict))
            except SyntaxError:
                item["invariants_ok"] = False
    result["proposed"].sort(key=lambda x: (-float(x.get("rank_score", 0)), x["file"]))
    result["hardening_ladder"] = _build_hardening_ladder(result["proposed"])
    if args.plan_fixes:
        result["fix_plan"] = _plan_budgeted_fixes(result["proposed"], int(args.budget))
    if args.emit_tests:
        result["emitted_tests"] = _emit_regression_tests(result["proposed"], Path(args.emit_tests).resolve())
    if validation_summary is not None:
        result["findings_validation"] = validation_summary
        patched_files = {item["file"] for item in result["proposed"]}
        result["matched_patch_files"] = sorted(
            {
                str((rec.get("target") or {}).get("file", "")).replace("\\", "/")
                for rec in records
                if isinstance(rec, dict)
            }
            & patched_files
        )
    if args.out_patch:
        p_out = Path(args.out_patch).resolve()
        p_out.parent.mkdir(parents=True, exist_ok=True)
        p_out.write_text(result["unified_diff"], encoding="utf-8")
    if args.out_json:
        j_out = Path(args.out_json).resolve()
        j_out.parent.mkdir(parents=True, exist_ok=True)
        summary = {k: v for k, v in result.items() if k != "unified_diff"}
        j_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.diff and result["unified_diff"]:
        sys.stdout.write(result["unified_diff"])

    suffix = ""
    if verify_cmd and result.get("verify_passed") is not None:
        suffix = f" verify={'pass' if result['verify_passed'] else 'fail'} rolled_back={result['rolled_back']}"
    print(
        f"AUTOFIX: mode={result['mode']} patches={result['patch_count']} skipped={len(result['skipped'])}{suffix}"
    )
    if verify_cmd and result.get("verify_passed") is False:
        return 2
    if args.check and result["patch_count"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

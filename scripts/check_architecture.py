#!/usr/bin/env python3
"""Architecture guardrails: line budgets, zero non-stdlib deps, isolated -I -S smoke, sync & checksums."""

from __future__ import annotations

import argparse
import ast
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SHARED_DIR = REPO_ROOT / "shared"
MAX_LINES_DEFAULT = 600

# Pre-v4 modules scheduled for follow-up decomposition; capped at their exact v3.3.0
# line count so they can only shrink, never grow. No Phase 1 refactored file is listed.
LEGACY_LINE_CEILINGS: dict[str, int] = {
    "shared/audit_iac.py": 781,
    "shared/autofix.py": 704,
    "shared/check_deps.py": 978,
    "shared/dep_reachability.py": 811,
    "shared/export_sarif.py": 838,
    "shared/map_frameworks.py": 639,
    "shared/mcp_audit.py": 1001,
    "shared/mcp_server.py": 880,
}


def _collect_py_targets() -> list[Path]:
    targets = [REPO_ROOT / "appsec.py"]
    for p in sorted(SHARED_DIR.rglob("*.py")):
        if "__pycache__" not in p.parts:
            targets.append(p)
    return targets


def check_line_limits(targets: list[Path]) -> tuple[list[str], int, int]:
    violations: list[str] = []
    max_new = 0
    max_any = 0
    for path in targets:
        rel = path.relative_to(REPO_ROOT).as_posix()
        n = len(path.read_text(encoding="utf-8").splitlines())
        max_any = max(max_any, n)
        if rel in LEGACY_LINE_CEILINGS:
            if n > LEGACY_LINE_CEILINGS[rel]:
                violations.append(f"LINE_LIMIT: {rel} grew to {n} lines (legacy ceiling {LEGACY_LINE_CEILINGS[rel]})")
        else:
            max_new = max(max_new, n)
            if n > MAX_LINES_DEFAULT:
                violations.append(f"LINE_LIMIT: {rel} has {n} lines (limit {MAX_LINES_DEFAULT})")
    return violations, max_new, max_any


def check_stdlib_only(targets: list[Path]) -> list[str]:
    stdlib = set(sys.stdlib_module_names)
    local = {"appsec", "shared"}
    for p in SHARED_DIR.glob("*.py"):
        if p.name != "__init__.py":
            local.add(p.stem)
    for d in SHARED_DIR.iterdir():
        if d.is_dir() and (d / "__init__.py").is_file():
            local.add(d.name)

    violations: list[str] = []
    for path in targets:
        rel = path.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top not in stdlib and top not in local:
                        violations.append(f"NON_STDLIB_IMPORT: {rel}:{node.lineno} imports {alias.name!r}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib and top not in local:
                    violations.append(f"NON_STDLIB_IMPORT: {rel}:{node.lineno} imports from {node.module!r}")
    return violations


def check_py311_compat() -> list[str]:
    """Ensure repo Python files avoid PEP 701 (Python 3.12+ only) f-string syntax."""
    violations: list[str] = []
    for path in sorted(REPO_ROOT.rglob("*.py")):
        if any(part in path.parts for part in (".git", "__pycache__", "dist", "build", ".tmp", "fixtures")):
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        src = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(src, filename=rel, feature_version=(3, 11))
        except SyntaxError as exc:
            violations.append(f"PY311_SYNTAX: {rel}:{exc.lineno} {exc.msg}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                outer = ast.get_source_segment(src, node) or ""
                for val in node.values:
                    if isinstance(val, ast.FormattedValue):
                        seg = ast.get_source_segment(src, val.value) or ""
                        if "\\" in seg:
                            violations.append(f"PY311_FSTRING_BACKSLASH: {rel}:{val.lineno} {seg[:80]}")
                        if outer.startswith(('f"', 'F"', 'rf"', 'fr"')) and '"' in seg:
                            violations.append(f"PY311_FSTRING_QUOTE: {rel}:{val.lineno} {seg[:80]}")
                        elif outer.startswith(("f'", "F'", "rf'", "fr'")) and "'" in seg:
                            violations.append(f"PY311_FSTRING_QUOTE: {rel}:{val.lineno} {seg[:80]}")
    return violations


def run_isolated_smoke() -> tuple[list[str], dict[str, str]]:
    """Verify CLI --help, rule scan, and MCP server startup under `python -I -S` (no site-packages)."""
    failures: list[str] = []
    results: dict[str, str] = {}
    base_cmd = [sys.executable, "-I", "-S"]

    p_help = subprocess.run(
        [*base_cmd, str(REPO_ROOT / "appsec.py"), "--help"],
        cwd=REPO_ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
    )
    if p_help.returncode != 0 or "usage: appsec" not in p_help.stdout.lower():
        failures.append(f"ISOLATED_CLI_HELP_FAIL: rc={p_help.returncode} stderr={p_help.stderr.strip()}")
        results["cli_help"] = "fail"
    else:
        results["cli_help"] = "pass"

    with tempfile.TemporaryDirectory(prefix="appsec-arch-smoke-") as td:
        tmp = Path(td)
        vuln_dir = tmp / "repo"
        vuln_dir.mkdir()
        (vuln_dir / "app.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
        out_json = tmp / "scan.json"
        p_scan = subprocess.run(
            [*base_cmd, str(REPO_ROOT / "shared" / "scan_rules.py"), "--repo", str(vuln_dir), "--packs", "web_api", "--out", str(out_json)],
            cwd=tmp, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
        )
        if p_scan.returncode != 0 or not out_json.is_file():
            failures.append(f"ISOLATED_SCAN_FAIL: rc={p_scan.returncode} stderr={p_scan.stderr.strip()}")
            results["rule_scan"] = "fail"
        else:
            data = json.loads(out_json.read_text(encoding="utf-8"))
            hit_ids = {c["rule_id"] for c in data.get("candidates", [])}
            if "WEB-CMD-001" not in hit_ids:
                failures.append(f"ISOLATED_SCAN_MISS: expected WEB-CMD-001, got {sorted(hit_ids)}")
                results["rule_scan"] = "fail"
            else:
                results["rule_scan"] = "pass"

    mcp_req = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "arch", "version": "1.0"}}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        + "\n"
    )
    p_mcp = subprocess.run(
        [*base_cmd, str(REPO_ROOT / "shared" / "mcp_server.py")],
        cwd=REPO_ROOT, input=mcp_req, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
    )
    lines = [ln for ln in p_mcp.stdout.splitlines() if ln.strip()]
    if p_mcp.returncode != 0 or len(lines) != 2:
        failures.append(f"ISOLATED_MCP_FAIL: rc={p_mcp.returncode} lines={len(lines)} stderr={p_mcp.stderr.strip()}")
        results["mcp_startup"] = "fail"
    else:
        r1 = json.loads(lines[0])
        r2 = json.loads(lines[1])
        if r1.get("id") == 1 and r2.get("id") == 2 and len(r2.get("result", {}).get("tools", [])) > 0:
            results["mcp_startup"] = "pass"
        else:
            failures.append(f"ISOLATED_MCP_BAD_RESPONSE: {lines}")
            results["mcp_startup"] = "fail"
    return failures, results


def run_subprocess_check(script_rel: str, flag: str) -> tuple[bool, str]:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / script_rel), flag],
        cwd=REPO_ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
    )
    msg = (proc.stdout.strip() or proc.stderr.strip())
    return proc.returncode == 0, msg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify repository architecture guardrails.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary.")
    args = parser.parse_args(argv)

    targets = _collect_py_targets()
    line_violations, max_new_lines, max_any_lines = check_line_limits(targets)
    import_violations = check_stdlib_only(targets)
    py311_violations = check_py311_compat()
    smoke_failures, smoke_results = run_isolated_smoke()
    sync_ok, sync_msg = run_subprocess_check("scripts/sync_shared.py", "--check")
    checksums_ok, checksums_msg = run_subprocess_check("scripts/build_checksums.py", "--check")

    errors: list[str] = list(line_violations) + list(import_violations) + list(py311_violations) + list(smoke_failures)
    if not sync_ok:
        errors.append(f"SYNC_CHECK_FAIL: {sync_msg}")
    if not checksums_ok:
        errors.append(f"CHECKSUMS_CHECK_FAIL: {checksums_msg}")

    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "files_checked": len(targets),
        "max_lines_limit": MAX_LINES_DEFAULT,
        "max_lines_enforced_files": max_new_lines,
        "max_lines_overall": max_any_lines,
        "legacy_ceiling_exceptions": LEGACY_LINE_CEILINGS,
        "non_stdlib_imports": len(import_violations),
        "isolated_smoke": smoke_results,
        "sync_check": "pass" if sync_ok else "fail",
        "checksums_check": "pass" if checksums_ok else "fail",
        "error_count": len(errors),
        "errors": errors,
        "passed": len(errors) == 0,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(
            f"ARCH_CHECK: status={status} files={len(targets)} max_enforced={max_new_lines}/{MAX_LINES_DEFAULT} "
            f"legacy_exceptions={len(LEGACY_LINE_CEILINGS)} non_stdlib={len(import_violations)} "
            f"smoke={smoke_results} sync={report['sync_check']} checksums={report['checksums_check']}"
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

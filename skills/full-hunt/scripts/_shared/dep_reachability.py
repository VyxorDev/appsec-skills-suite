#!/usr/bin/env python3
"""Zero-dependency static dependency reachability analyzer with CycloneDX 1.7 Auto-VEX mapping."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_deps import (  # noqa: E402
    REQ_LINE_RE,
    _parse_go_mod,
    _parse_package_json,
    _parse_package_lock_json,
    _parse_requirements_txt,
    suggest_upgrade_hint,
)
from comment_stripper import strip_comments_preserve_lines  # noqa: E402

SCHEMA_VERSION = "1.0.0"
MAX_FILE_BYTES = 2 * 1024 * 1024
EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures"}
)

# Common PyPI distribution-name -> import module-name mappings
PYPI_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "beautifulsoup4": ("bs4",),
    "pillow": ("PIL",),
    "pyyaml": ("yaml",),
    "scikit-learn": ("sklearn",),
    "python-dotenv": ("dotenv",),
    "pyjwt": ("jwt",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "protobuf": ("google.protobuf", "google"),
    "typing-extensions": ("typing_extensions",),
    "psycopg2-binary": ("psycopg2",),
    "python-dateutil": ("dateutil",),
    "attrs": ("attr", "attrs"),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "msgpack-python": ("msgpack",),
    "ruamel.yaml": ("ruamel",),
    "google-genai": ("google.genai", "google"),
    "google-api-python-client": ("googleapiclient",),
}

JS_IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"]*?\s+from\s+)?["']([^"']+)["']"""
    r"""|\brequire\s*\(\s*["']([^"']+)["']\s*\)"""
    r"""|\bimport\s*\(\s*["']([^"']+)["']\s*\)"""
)
JS_DYNAMIC_IMPORT_RE = re.compile(r"""\b(?:require|import)\s*\(\s*(?!["'])[^)]+\)""")

GO_SINGLE_IMPORT_RE = re.compile(r'^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"', re.MULTILINE)
GO_BLOCK_IMPORT_RE = re.compile(r"\bimport\s*\(([\s\S]*?)\)", re.MULTILINE)
GO_QUOTED_RE = re.compile(r'"([^"]+)"')

DEV_GROUP_NAMES = frozenset({"dev", "test", "tests", "lint", "typing", "docs", "ci"})


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _norm_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _is_test_file(rel_posix: str) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    if low.startswith(("tests/", "test/", "evals/", "__tests__/")) or "/tests/" in low or "/test/" in low:
        return True
    return name.startswith("test_") or "_test." in name or ".test." in name or ".spec." in name


def _clean_version_for_purl(spec: str) -> str:
    s = spec.strip()
    m = re.match(r"^(?:===|==|~=|\^|~|>=|<=|>|<)?\s*([0-9][A-Za-z0-9._-]*)", s)
    return m.group(1) if m else ""


def _build_purl(ecosystem: str, name: str, spec: str) -> str:
    ver = _clean_version_for_purl(spec)
    if ecosystem == "npm" and name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        base = f"pkg:npm/{scope.replace('@', '%40')}/{pkg}"
    elif ecosystem == "go":
        base = f"pkg:golang/{name}"
    else:
        base = f"pkg:{ecosystem}/{_norm_pkg(name)}"
    return f"{base}@{ver}" if ver else base


def _js_root_pkg(specifier: str) -> str | None:
    if not specifier or specifier.startswith((".", "/", "node:")):
        return None
    if specifier.startswith("@"):
        parts = specifier.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else specifier
    return specifier.split("/", 1)[0]


def _collect_declared_deps(repo: Path) -> tuple[list[dict[str, Any]], set[str]]:
    """Return (declared_deps, config_script_text_tokens)."""
    deps: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    script_corpus: list[str] = []

    def _add(eco: str, name: str, spec: str, rel: str, scope: str) -> None:
        if not name or name.startswith(("git+https://", "git+http://", "git+ssh://")):
            return
        key = (eco, _norm_pkg(name) if eco == "pypi" else name)
        if key in seen_keys:
            return
        seen_keys.add(key)
        deps.append(
            {
                "ecosystem": eco,
                "name": name,
                "spec": spec,
                "purl": _build_purl(eco, name, spec),
                "declared_in": rel,
                "declared_scope": scope,
            }
        )

    # pyproject.toml (runtime vs dev/test/lint optional-dependencies & dependency-groups)
    pyproj = repo / "pyproject.toml"
    if pyproj.is_file() and not pyproj.is_symlink():
        try:
            data = tomllib.loads(pyproj.read_text(encoding="utf-8-sig"))
            proj = data.get("project") if isinstance(data.get("project"), dict) else {}
            for raw in proj.get("dependencies", []) or []:
                m = REQ_LINE_RE.match(str(raw).strip())
                if m:
                    _add("pypi", m.group(1), m.group(2).split(";", 1)[0].strip(), "pyproject.toml", "runtime")
            opt = proj.get("optional-dependencies") if isinstance(proj.get("optional-dependencies"), dict) else {}
            for grp, vals in opt.items():
                scope = "dev" if str(grp).lower() in DEV_GROUP_NAMES else "runtime"
                if isinstance(vals, list):
                    for raw in vals:
                        m = REQ_LINE_RE.match(str(raw).strip())
                        if m:
                            _add("pypi", m.group(1), m.group(2).split(";", 1)[0].strip(), "pyproject.toml", scope)
            dep_groups = data.get("dependency-groups") if isinstance(data.get("dependency-groups"), dict) else {}
            for grp, vals in dep_groups.items():
                scope = "dev" if str(grp).lower() in DEV_GROUP_NAMES else "runtime"
                if isinstance(vals, list):
                    for raw in vals:
                        if isinstance(raw, str):
                            m = REQ_LINE_RE.match(raw.strip())
                            if m:
                                _add("pypi", m.group(1), m.group(2).split(";", 1)[0].strip(), "pyproject.toml", scope)
            # Capture console scripts / entry-points
            for sec in ("scripts", "gui-scripts", "entry-points"):
                val = proj.get(sec)
                if val:
                    script_corpus.append(json.dumps(val))
        except (OSError, tomllib.TOMLDecodeError):
            pass

    # requirements*.txt
    for req in sorted(repo.glob("requirements*.txt")):
        if not req.is_file() or req.is_symlink():
            continue
        low = req.name.lower()
        scope = "dev" if any(tok in low for tok in ("dev", "test", "lint", "doc")) else "runtime"
        try:
            for name, spec in _parse_requirements_txt(req):
                _add("pypi", name, spec, req.name, scope)
        except OSError:
            pass

    # package-lock.json preferred for exact versions, fallback/complement package.json
    pkg_lock = repo / "package-lock.json"
    if pkg_lock.is_file() and not pkg_lock.is_symlink():
        try:
            for name, ver, scope in _parse_package_lock_json(pkg_lock):
                _add("npm", name, ver, "package-lock.json", scope)
        except (OSError, json.JSONDecodeError):
            pass

    pkg_json = repo / "package.json"
    if pkg_json.is_file() and not pkg_json.is_symlink():
        try:
            pdata = json.loads(pkg_json.read_text(encoding="utf-8-sig"))
            if isinstance(pdata, dict):
                for section, scope in (
                    ("dependencies", "runtime"),
                    ("devDependencies", "dev"),
                    ("optionalDependencies", "optional"),
                ):
                    mapping = pdata.get(section)
                    if isinstance(mapping, dict):
                        for name, ver in sorted(mapping.items()):
                            _add("npm", str(name), str(ver), "package.json", scope)
                if isinstance(pdata.get("scripts"), dict):
                    script_corpus.append(" ".join(str(v) for v in pdata["scripts"].values()))
                if pdata.get("bin"):
                    script_corpus.append(json.dumps(pdata["bin"]))
        except (OSError, json.JSONDecodeError):
            pass

    # go.mod (direct require entries only — skip // indirect)
    go_mod = repo / "go.mod"
    if go_mod.is_file() and not go_mod.is_symlink():
        try:
            raw_lines = go_mod.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            indirect_mods: set[str] = set()
            for rl in raw_lines:
                if "// indirect" in rl:
                    toks = rl.split("//", 1)[0].strip().split()
                    if toks:
                        indirect_mods.add(toks[0])
            for name, ver in _parse_go_mod(go_mod):
                if name in indirect_mods:
                    continue
                _add("go", name, ver, "go.mod", "runtime")
        except OSError:
            pass

    # Gather Dockerfile & workflow command references (CLI/driver packages like uvicorn/ruff/eslint)
    for df in sorted(repo.glob("Dockerfile*")):
        if df.is_file() and not df.is_symlink():
            try:
                script_corpus.append(df.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
    wf_dir = repo / ".github" / "workflows"
    if wf_dir.is_dir():
        for wf in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))):
            if wf.is_file() and not wf.is_symlink():
                try:
                    script_corpus.append(wf.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass

    tokens = set(re.findall(r"[A-Za-z0-9@._/-]+", " ".join(script_corpus).lower()))
    return deps, tokens


def _scan_python_imports(
    text: str,
    rel: str,
    is_test: bool,
    prod_sites: dict[str, list[dict[str, Any]]],
    test_sites: dict[str, list[dict[str, Any]]],
    call_counts: dict[str, int],
) -> bool:
    """Return True if non-literal dynamic import detected."""
    dynamic = False
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return False

    target = test_sites if is_test else prod_sites
    aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                top = mod.split(".", 1)[0]
                target.setdefault(mod, []).append({"file": rel, "line": node.lineno})
                if top != mod:
                    target.setdefault(top, []).append({"file": rel, "line": node.lineno})
                aliases[alias.asname or top] = top
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue
            mod = node.module or ""
            if mod:
                top = mod.split(".", 1)[0]
                target.setdefault(mod, []).append({"file": rel, "line": node.lineno})
                if top != mod:
                    target.setdefault(top, []).append({"file": rel, "line": node.lineno})
                for alias in node.names:
                    aliases[alias.asname or alias.name] = top
        elif isinstance(node, ast.Call):
            fn = node.func
            dotted = ""
            if isinstance(fn, ast.Name):
                dotted = fn.id
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                dotted = f"{fn.value.id}.{fn.attr}"
            if dotted in ("importlib.import_module", "__import__", "import_module") and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    mod = arg0.value
                    top = mod.split(".", 1)[0]
                    target.setdefault(mod, []).append({"file": rel, "line": node.lineno})
                    if top != mod:
                        target.setdefault(top, []).append({"file": rel, "line": node.lineno})
                else:
                    dynamic = True
            # Count call sites against imported module aliases
            if not is_test:
                root_name = ""
                if isinstance(fn, ast.Name):
                    root_name = fn.id
                elif isinstance(fn, ast.Attribute):
                    cur: ast.AST = fn.value
                    while isinstance(cur, ast.Attribute):
                        cur = cur.value
                    if isinstance(cur, ast.Name):
                        root_name = cur.id
                if root_name and root_name in aliases:
                    mod_top = aliases[root_name]
                    call_counts[mod_top] = call_counts.get(mod_top, 0) + 1
    return dynamic


def _scan_js_imports(
    text: str,
    rel: str,
    is_test: bool,
    prod_sites: dict[str, list[dict[str, Any]]],
    test_sites: dict[str, list[dict[str, Any]]],
) -> bool:
    stripped = strip_comments_preserve_lines(text, rel)
    dynamic = bool(JS_DYNAMIC_IMPORT_RE.search(stripped))
    target = test_sites if is_test else prod_sites
    for m in JS_IMPORT_RE.finditer(stripped):
        spec = m.group(1) or m.group(2) or m.group(3)
        pkg = _js_root_pkg(spec)
        if pkg:
            line_no = stripped.count("\n", 0, m.start()) + 1
            target.setdefault(pkg, []).append({"file": rel, "line": line_no})
    return dynamic


def _scan_go_imports(
    text: str,
    rel: str,
    is_test: bool,
    prod_sites: dict[str, list[dict[str, Any]]],
    test_sites: dict[str, list[dict[str, Any]]],
) -> None:
    target = test_sites if is_test else prod_sites
    for m in GO_SINGLE_IMPORT_RE.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        target.setdefault(m.group(1), []).append({"file": rel, "line": line_no})
    for bm in GO_BLOCK_IMPORT_RE.finditer(text):
        block_start = bm.start(1)
        for qm in GO_QUOTED_RE.finditer(bm.group(1)):
            line_no = text.count("\n", 0, block_start + qm.start()) + 1
            target.setdefault(qm.group(1), []).append({"file": rel, "line": line_no})


def _candidate_py_names(dist_name: str) -> list[str]:
    norm = _norm_pkg(dist_name)
    cands: list[str] = list(PYPI_IMPORT_ALIASES.get(norm, ()))
    cands.append(dist_name.replace("-", "_"))
    cands.append(norm.replace("-", "_"))
    cands.append(norm.split("-", 1)[0])
    return list(dict.fromkeys(cands))


def _match_sites(dep: dict[str, Any], sites: dict[str, list[dict[str, Any]]], call_counts: dict[str, int]) -> tuple[list[dict[str, Any]], int]:
    eco = dep["ecosystem"]
    name = dep["name"]
    matched: list[dict[str, Any]] = []
    calls = 0
    if eco == "pypi":
        cands = _candidate_py_names(name)
        for c in cands:
            if c in sites:
                matched.extend(sites[c])
            top = c.split(".", 1)[0]
            calls += call_counts.get(top, 0)
        # Case-insensitive fallback (e.g. PIL vs pil)
        if not matched:
            low_cands = {c.lower() for c in cands}
            for mod_key, slist in sites.items():
                if mod_key.lower() in low_cands:
                    matched.extend(slist)
                    calls += call_counts.get(mod_key.split(".", 1)[0], 0)
    elif eco == "npm":
        matched.extend(sites.get(name, []))
    elif eco == "go":
        for imp_path, slist in sites.items():
            if imp_path == name or imp_path.startswith(name + "/"):
                matched.extend(slist)
    # Dedupe & sort deterministically
    uniq = sorted({(s["file"], int(s["line"])): s for s in matched}.values(), key=lambda x: (x["file"], x["line"]))
    return uniq, calls


def analyze_reachability(repo: Path) -> dict[str, Any]:
    declared, script_tokens = _collect_declared_deps(repo)

    py_prod: dict[str, list[dict[str, Any]]] = {}
    py_test: dict[str, list[dict[str, Any]]] = {}
    py_calls: dict[str, int] = {}
    js_prod: dict[str, list[dict[str, Any]]] = {}
    js_test: dict[str, list[dict[str, Any]]] = {}
    go_prod: dict[str, list[dict[str, Any]]] = {}
    go_test: dict[str, list[dict[str, Any]]] = {}
    dyn_detected = {"pypi": False, "npm": False, "go": False}

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            ext = full.suffix.lower()
            if ext not in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go"):
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = full.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            rel = full.relative_to(repo).as_posix()
            is_test = _is_test_file(rel)
            if ext == ".py":
                if _scan_python_imports(text, rel, is_test, py_prod, py_test, py_calls):
                    dyn_detected["pypi"] = True
            elif ext == ".go":
                _scan_go_imports(text, rel, is_test, go_prod, go_test)
            else:
                if _scan_js_imports(text, rel, is_test, js_prod, js_test):
                    dyn_detected["npm"] = True

    results: list[dict[str, Any]] = []
    counts = {"reachable": 0, "dev-only": 0, "unused": 0}
    for dep in declared:
        eco = dep["ecosystem"]
        name = dep["name"]
        scope = dep["declared_scope"]
        if eco == "pypi":
            prod_sites, prod_calls = _match_sites(dep, py_prod, py_calls)
            test_sites, _ = _match_sites(dep, py_test, {})
        elif eco == "npm":
            prod_sites, prod_calls = _match_sites(dep, js_prod, {})
            test_sites, _ = _match_sites(dep, js_test, {})
        else:
            prod_sites, prod_calls = _match_sites(dep, go_prod, {})
            test_sites, _ = _match_sites(dep, go_test, {})

        in_scripts = name.lower() in script_tokens or _norm_pkg(name) in script_tokens
        reason = ""
        if prod_sites:
            cls = "reachable"
            vex_state = "affected_or_review"
            vex_just = None
            reason = "imported_in_production"
        elif in_scripts and scope != "dev":
            cls = "reachable"
            vex_state = "affected_or_review"
            vex_just = None
            reason = "plugin_or_cli_package"
        elif scope == "dev" or test_sites:
            cls = "dev-only"
            vex_state = "not_affected"
            vex_just = "code_not_reachable"
            reason = "dev_or_test_scope_only"
        else:
            cls = "unused"
            if dyn_detected.get(eco, False):
                vex_state = "in_triage"
                vex_just = None
                reason = "no_static_import_but_dynamic_import_detected"
            else:
                vex_state = "not_affected"
                vex_just = "code_not_present"
                reason = "no_static_import_or_script_reference"

        counts[cls] += 1
        upgrade_hint = (
            suggest_upgrade_hint(eco, name, str(dep.get("spec") or ""))
            if cls == "reachable"
            else None
        )
        entry: dict[str, Any] = {
            **dep,
            "classification": cls,
            "reason": reason,
            "vex_state": vex_state,
            "vex_justification": vex_just,
            "import_sites": prod_sites if prod_sites else test_sites,
            "call_site_count": prod_calls,
        }
        if upgrade_hint is not None:
            entry["upgrade_hint"] = upgrade_hint
        results.append(entry)

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "summary": {
            "total_direct_deps": len(results),
            "reachable": counts["reachable"],
            "dev_only": counts["dev-only"],
            "unused": counts["unused"],
            "dynamic_imports_detected": dyn_detected,
        },
        "dependencies": results,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Static dependency reachability analyzer with Auto-VEX output.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", help="Optional output reachability JSON report path.")
    parser.add_argument("--emit-vex", help="Optional output CycloneDX 1.7 VEX JSON path.")
    parser.add_argument("--product-name", default="", help="Product name for emitted VEX (defaults to repo name).")
    parser.add_argument("--deterministic", action="store_true", help="Emit deterministic UUID5 serialNumber for VEX.")
    parser.add_argument("--fail-on-unused", action="store_true", help="Exit 2 if any unused runtime dependency is found.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    report = analyze_reachability(repo)
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.emit_vex:
        from generate_provenance import build_vex  # noqa: E402

        vex = build_vex(
            {},
            args.product_name or repo.name,
            deterministic=bool(args.deterministic),
            reachability_data=report,
        )
        vex_path = Path(args.emit_vex).resolve()
        vex_path.parent.mkdir(parents=True, exist_ok=True)
        vex_path.write_text(json.dumps(vex, indent=2) + "\n", encoding="utf-8")

    s = report["summary"]
    print(
        f"REACHABILITY: total={s['total_direct_deps']} reachable={s['reachable']} "
        f"dev_only={s['dev_only']} unused={s['unused']}"
    )
    if args.fail_on_unused and s["unused"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

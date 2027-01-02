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


def _parse_ver_tuple(raw: str) -> tuple[int, ...] | None:
    cleaned = _clean_version_for_purl(raw).lstrip("vV")
    nums = re.findall(r"\d+", cleaned.split("-", 1)[0])
    if not nums:
        return None
    return tuple(int(x) for x in nums[:4])


def _version_matches_constraint(version: str, constraint: str) -> bool:
    v = _parse_ver_tuple(version)
    c_str = constraint.strip()
    if not c_str:
        return True
    if v is None:
        return False
    for clause in c_str.split(","):
        cl = clause.strip()
        if not cl:
            continue
        m = re.match(r"^(<=|>=|==|<|>)\s*(.+)$", cl)
        if not m:
            if cl.lstrip("vV") != version.lstrip("vV"):
                return False
            continue
        op, rhs_raw = m.group(1), m.group(2)
        rhs = _parse_ver_tuple(rhs_raw)
        if rhs is None:
            return False
        # Pad tuples to equal length for lexicographic numeric compare
        mlen = max(len(v), len(rhs))
        lv = v + (0,) * (mlen - len(v))
        rv = rhs + (0,) * (mlen - len(rhs))
        if op == "<" and not (lv < rv):
            return False
        if op == "<=" and not (lv <= rv):
            return False
        if op == ">" and not (lv > rv):
            return False
        if op == ">=" and not (lv >= rv):
            return False
        if op == "==" and not (lv == rv):
            return False
    return True


def _osv_eco_norm(raw: str) -> str:
    low = raw.strip().lower()
    if low in ("pypi", "python"):
        return "pypi"
    if low in ("npm", "node", "javascript"):
        return "npm"
    if low in ("go", "golang"):
        return "go"
    return low


def load_advisory_db(db_path: Path | None) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """Load an offline OSV or simplified JSON advisory snapshot keyed by (ecosystem, normalized_name)."""
    index: dict[tuple[str, str], list[dict[str, Any]]] = {}
    if db_path is None:
        return index
    data = json.loads(db_path.read_text(encoding="utf-8-sig"))

    def _add(eco: str, pkg: str, entry: dict[str, Any]) -> None:
        ne = _osv_eco_norm(eco)
        np = _norm_pkg(pkg) if ne == "pypi" else pkg.strip()
        index.setdefault((ne, np), []).append(entry)

    # Format A: {"pypi": {"requests": [{"id": "CVE-...", "affected": "<2.32.0", ...}]}}
    if isinstance(data, dict) and not any(k in data for k in ("vulns", "advisories", "id")):
        for eco_key, pkg_map in data.items():
            if not isinstance(pkg_map, dict):
                continue
            for pkg_name, advs in pkg_map.items():
                if not isinstance(advs, list):
                    continue
                for adv in advs:
                    if isinstance(adv, dict):
                        _add(eco_key, pkg_name, {
                            "id": str(adv.get("id", "")),
                            "aliases": list(adv.get("aliases", [])),
                            "severity": str(adv.get("severity", "high")).lower(),
                            "summary": str(adv.get("summary", "")),
                            "affected": str(adv.get("affected", "")),
                            "fixed": str(adv.get("fixed", "")),
                            "versions": list(adv.get("versions", [])),
                            "ranges": [],
                        })
        return index

    # Format B: OSV list, single OSV object, or {"vulns": [...]} / {"advisories": [...]}
    records: list[Any]
    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        if isinstance(data.get("vulns"), list):
            records = data["vulns"]
        elif isinstance(data.get("advisories"), list):
            records = data["advisories"]
        elif data.get("id"):
            records = [data]
        else:
            records = []
    else:
        records = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        adv_id = str(rec.get("id", ""))
        aliases = [str(a) for a in rec.get("aliases", []) if isinstance(a, str)]
        summary = str(rec.get("summary") or rec.get("details") or "")[:240]
        db_spec = rec.get("database_specific") if isinstance(rec.get("database_specific"), dict) else {}
        sev = str(db_spec.get("severity") or rec.get("severity") or "high")
        if isinstance(rec.get("severity"), list):
            sev = str(db_spec.get("severity") or "high")
        sev = sev.lower()

        if isinstance(rec.get("affected"), list):
            for aff in rec["affected"]:
                if not isinstance(aff, dict):
                    continue
                pkg_obj = aff.get("package") if isinstance(aff.get("package"), dict) else {}
                eco = str(pkg_obj.get("ecosystem") or rec.get("ecosystem") or "")
                pkg = str(pkg_obj.get("name") or rec.get("package") or "")
                if not eco or not pkg:
                    continue
                _add(eco, pkg, {
                    "id": adv_id,
                    "aliases": aliases,
                    "severity": sev,
                    "summary": summary,
                    "affected": "",
                    "fixed": "",
                    "versions": [str(v) for v in aff.get("versions", []) if isinstance(v, str)],
                    "ranges": list(aff.get("ranges", [])) if isinstance(aff.get("ranges"), list) else [],
                })
        elif rec.get("ecosystem") and rec.get("package"):
            _add(str(rec["ecosystem"]), str(rec["package"]), {
                "id": adv_id,
                "aliases": aliases,
                "severity": sev,
                "summary": summary,
                "affected": str(rec.get("affected", "")),
                "fixed": str(rec.get("fixed", "")),
                "versions": [str(v) for v in rec.get("versions", []) if isinstance(v, str)],
                "ranges": [],
            })
    return index


def _match_advisories(dep: dict[str, Any], adv_index: dict[tuple[str, str], list[dict[str, Any]]]) -> list[dict[str, Any]]:
    if not adv_index:
        return []
    eco = _osv_eco_norm(dep["ecosystem"])
    name = _norm_pkg(dep["name"]) if eco == "pypi" else dep["name"]
    cands = adv_index.get((eco, name), [])
    if not cands:
        return []
    ver = _clean_version_for_purl(str(dep.get("spec") or ""))
    hits: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for adv in cands:
        matched = False
        fixed_ver = adv.get("fixed", "")
        if ver and adv.get("versions") and ver in adv["versions"]:
            matched = True
        elif adv.get("affected"):
            matched = _version_matches_constraint(ver, adv["affected"])
        elif adv.get("ranges"):
            for rng in adv["ranges"]:
                if not isinstance(rng, dict):
                    continue
                events = rng.get("events", [])
                intro = ""
                fixed = ""
                for ev in events:
                    if isinstance(ev, dict):
                        if "introduced" in ev:
                            intro = str(ev["introduced"])
                        if "fixed" in ev:
                            fixed = str(ev["fixed"])
                if not ver:
                    continue
                ok_low = True if intro in ("", "0") else _version_matches_constraint(ver, f">={intro}")
                ok_high = True if not fixed else _version_matches_constraint(ver, f"<{fixed}")
                if ok_low and ok_high:
                    matched = True
                    if fixed and not fixed_ver:
                        fixed_ver = fixed
                    break
        elif not ver:
            matched = True
        if matched and adv["id"] not in seen_ids:
            seen_ids.add(adv["id"])
            hits.append(
                {
                    "id": adv["id"],
                    "aliases": adv.get("aliases", []),
                    "severity": adv.get("severity", "high"),
                    "summary": adv.get("summary", ""),
                    "fixed": fixed_ver,
                }
            )
    return hits


def analyze_reachability(repo: Path, advisory_db: Path | None = None) -> dict[str, Any]:
    declared, script_tokens = _collect_declared_deps(repo)
    adv_index = load_advisory_db(advisory_db)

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
    total_cve_matches = 0
    reachable_cves = 0
    suppressed_unreachable_cves = 0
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
        if adv_index:
            matched_advs = _match_advisories(dep, adv_index)
            entry["advisories"] = matched_advs
            if matched_advs:
                total_cve_matches += len(matched_advs)
                if cls == "reachable":
                    reachable_cves += len(matched_advs)
                else:
                    suppressed_unreachable_cves += len(matched_advs)
        results.append(entry)

    summary_obj: dict[str, Any] = {
        "total_direct_deps": len(results),
        "reachable": counts["reachable"],
        "dev_only": counts["dev-only"],
        "unused": counts["unused"],
        "dynamic_imports_detected": dyn_detected,
    }
    if adv_index:
        summary_obj["advisory_db"] = advisory_db.name if advisory_db else ""
        summary_obj["cve_matches"] = total_cve_matches
        summary_obj["reachable_cves"] = reachable_cves
        summary_obj["suppressed_unreachable_cves"] = suppressed_unreachable_cves

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "summary": summary_obj,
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
    parser.add_argument("--advisory-db", default="", help="Optional offline OSV/JSON advisory snapshot to map reachable deps to CVEs.")
    parser.add_argument("--fail-on-unused", action="store_true", help="Exit 2 if any unused runtime dependency is found.")
    parser.add_argument("--fail-on-cve", action="store_true", help="Exit 2 if any reachable dependency matches a CVE in --advisory-db.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    adv_path: Path | None = None
    if args.advisory_db:
        adv_path = Path(args.advisory_db).resolve()
        if not adv_path.is_file():
            print(f"ERROR: advisory DB file not found: {adv_path}", file=sys.stderr)
            return 1

    report = analyze_reachability(repo, advisory_db=adv_path)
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
    cve_suffix = f" reachable_cves={s['reachable_cves']} suppressed_cves={s['suppressed_unreachable_cves']}" if "cve_matches" in s else ""
    print(
        f"REACHABILITY: total={s['total_direct_deps']} reachable={s['reachable']} "
        f"dev_only={s['dev_only']} unused={s['unused']}{cve_suffix}"
    )
    if args.fail_on_cve and s.get("reachable_cves", 0) > 0:
        return 2
    if args.fail_on_unused and s["unused"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline-by-default slopsquatting, typosquatting, and version-pinning dependency checker."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tarfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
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

EXCLUDED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures"}
)

KNOWN_SLOPSQUAT_PACKAGES: frozenset[str] = frozenset(
    {
        "huggingface-cli",
        "gpt-helper",
        "llm-utils",
        "chatgpt-helper",
        "langchain-utils",
        "openai-helper",
        "pyodbc-binary",
        "flask-auth-helper",
        "react-auth-utils",
        "fastapi-auth-helper",
        "django-rest-helper",
        "pytorch-helper",
        "anthropic-helper",
        "gemini-helper",
        "aws-boto3-helper",
        "crypto-utils-py",
    }
)

TOP_PYPI_PACKAGES: frozenset[str] = frozenset(
    {
        "requests",
        "urllib3",
        "numpy",
        "pandas",
        "scipy",
        "flask",
        "django",
        "fastapi",
        "uvicorn",
        "pydantic",
        "sqlalchemy",
        "pytest",
        "click",
        "typer",
        "pyyaml",
        "cryptography",
        "pillow",
        "boto3",
        "httpx",
        "aiohttp",
        "jinja2",
        "setuptools",
        "beautifulsoup4",
        "matplotlib",
        "transformers",
        "openai",
        "anthropic",
        "torch",
        "redis",
        "celery",
    }
)

TOP_NPM_PACKAGES: frozenset[str] = frozenset(
    {
        "lodash",
        "express",
        "react",
        "next",
        "axios",
        "typescript",
        "eslint",
        "prettier",
        "zod",
        "dotenv",
        "chalk",
        "commander",
        "jsonwebtoken",
        "bcrypt",
        "bcryptjs",
        "mongoose",
        "prisma",
        "tailwindcss",
        "webpack",
        "vite",
        "jest",
        "vitest",
        "mocha",
        "sequelize",
        "fastify",
        "cors",
        "helmet",
        "openai",
    }
)

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$")
GIT_SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{7,40}(?:[#?].*)?$")


def _norm_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _levenshtein_is_one(a: str, b: str) -> bool:
    """Return True iff Levenshtein edit distance between a and b is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = sum(1 for ca, cb in zip(a, b) if ca != cb)
        if diffs == 1:
            return True
        # Check single adjacent transposition (e.g. reqeusts -> requests, lodahs -> lodash)
        diff_idx = [i for i, (ca, cb) in enumerate(zip(a, b)) if ca != cb]
        if len(diff_idx) == 2 and diff_idx[1] == diff_idx[0] + 1:
            i, j = diff_idx
            return a[i] == b[j] and a[j] == b[i]
        return False
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    i = j = 0
    edits = 0
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            edits += 1
            if edits > 1:
                return False
            j += 1
    return True


def _find_typosquat(pkg: str, popular: frozenset[str]) -> str | None:
    norm = _norm_pkg(pkg)
    if norm in popular or len(norm) < 4:
        return None
    for target in sorted(popular):
        # Exact match after separator normalization (hyphen/underscore confusion)
        if pkg.lower() != target and norm == _norm_pkg(target):
            return target
        if _levenshtein_is_one(norm, target):
            return target
    return None


def _is_unpinned_spec(spec: str) -> bool:
    s = spec.strip()
    if s in ("*", "latest", "x", "X"):
        return True
    if s.startswith(("git+https://", "git+http://", "git+ssh://")):
        return GIT_SHA_PIN_RE.search(s) is None
    return False


def _parse_requirements_txt(path: Path) -> list[tuple[str, str]]:
    deps: list[tuple[str, str]] = []
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if line.startswith(("git+https://", "git+http://", "git+ssh://")):
            deps.append((line, line))
            continue
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        name = m.group(1)
        spec = m.group(2).split(";", 1)[0].strip()
        if spec.startswith("@"):
            spec = spec[1:].strip()
        deps.append((name, spec))
    return deps


def _parse_pyproject_toml(path: Path) -> list[tuple[str, str]]:
    deps: list[tuple[str, str]] = []
    data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    raw_list: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        if isinstance(project.get("dependencies"), list):
            raw_list.extend(str(x) for x in project["dependencies"])
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for vals in opt.values():
                if isinstance(vals, list):
                    raw_list.extend(str(x) for x in vals)
    for item in raw_list:
        line = item.strip()
        if not line:
            continue
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        name = m.group(1)
        spec = m.group(2).split(";", 1)[0].strip()
        if spec.startswith("@"):
            spec = spec[1:].strip()
        deps.append((name, spec))
    return deps


def _parse_package_json(path: Path) -> list[tuple[str, str]]:
    deps: list[tuple[str, str]] = []
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        return deps
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        mapping = data.get(section)
        if isinstance(mapping, dict):
            for pkg, ver in sorted(mapping.items()):
                deps.append((str(pkg), str(ver)))
    return deps


def _parse_package_lock_json(path: Path) -> list[tuple[str, str, str]]:
    """Parse direct dependencies from package-lock.json (v2/v3). Returns (name, version, scope)."""
    deps: list[tuple[str, str, str]] = []
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        return deps
    packages = data.get("packages")
    if isinstance(packages, dict) and isinstance(packages.get(""), dict):
        root = packages[""]
        for section, scope in (
            ("dependencies", "runtime"),
            ("devDependencies", "dev"),
            ("optionalDependencies", "optional"),
        ):
            mapping = root.get(section)
            if isinstance(mapping, dict):
                for pkg, spec in sorted(mapping.items()):
                    # Resolve exact installed version from packages["node_modules/<pkg>"] if present
                    nm_entry = packages.get(f"node_modules/{pkg}")
                    ver = str(nm_entry.get("version")) if isinstance(nm_entry, dict) and nm_entry.get("version") else str(spec)
                    deps.append((str(pkg), ver, scope))
        return deps
    # v1 fallback: top-level dependencies with non-dev or dev flag
    legacy = data.get("dependencies")
    if isinstance(legacy, dict):
        for pkg, meta in sorted(legacy.items()):
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version", ""))
            scope = "dev" if meta.get("dev") is True else "runtime"
            deps.append((str(pkg), ver, scope))
    return deps


def _parse_go_mod(path: Path) -> list[tuple[str, str]]:
    deps: list[tuple[str, str]] = []
    in_block = False
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line == "require (":
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require ") and "(" not in line:
            parts = line[len("require "):].split()
            if len(parts) >= 2:
                deps.append((parts[0], parts[1]))
        elif in_block:
            parts = line.split()
            if len(parts) >= 2:
                deps.append((parts[0], parts[1]))
    return deps


ALLOWED_REGISTRY_HOSTS: frozenset[str] = frozenset({"pypi.org", "registry.npmjs.org"})


def _check_registry_exists(ecosystem: str, pkg: str, timeout: float = 5.0) -> bool | None:
    """Return True if exists, False if HTTP 404, None on transient/network error."""
    safe_pkg = urllib.parse.quote(pkg, safe="@")
    if ecosystem == "pypi":
        url = f"https://pypi.org/pypi/{safe_pkg}/json"
    elif ecosystem == "npm":
        url = f"https://registry.npmjs.org/{safe_pkg}"
    else:
        return None
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_REGISTRY_HOSTS:
        raise ValueError(f"Blocked non-allowlisted registry URL: {url!r}")
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "appsec-skills-suite/2.8.0"})
    try:
        # appsec-ignore: WEB-SSRF-001 -- reason: https enforced with pinned pypi.org/registry.npmjs.org host allowlist
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        return None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def _collect_manifests(repo: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        for name in sorted(filenames):
            low = name.lower()
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            if low.startswith("requirements") and low.endswith(".txt"):
                found.append(("pypi", full))
            elif low == "pyproject.toml":
                found.append(("pypi", full))
            elif low == "package.json":
                found.append(("npm", full))
            elif low == "go.mod":
                found.append(("go", full))
    return found


def scan_dependencies(
    repo: Path,
    verify_registries: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    manifests = _collect_manifests(repo)
    findings: list[dict[str, Any]] = []
    checked_count = 0

    for ecosystem, path in manifests:
        rel = path.relative_to(repo).as_posix()
        try:
            low = path.name.lower()
            if low.endswith(".txt"):
                deps = _parse_requirements_txt(path)
            elif low == "pyproject.toml":
                deps = _parse_pyproject_toml(path)
            elif low == "package.json":
                deps = _parse_package_json(path)
            elif low == "go.mod":
                deps = _parse_go_mod(path)
            else:
                continue
        except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError):
            continue

        popular = TOP_PYPI_PACKAGES if ecosystem == "pypi" else (TOP_NPM_PACKAGES if ecosystem == "npm" else frozenset())

        for pkg, spec in deps:
            checked_count += 1
            norm = _norm_pkg(pkg)

            if _is_unpinned_spec(spec):
                findings.append(
                    {
                        "rule_id": "DEP-PIN-001",
                        "severity": "low",
                        "ecosystem": ecosystem,
                        "package": pkg,
                        "spec": spec,
                        "file": rel,
                        "title": f"Unpinned dependency version or git URL: {pkg}",
                        "detail": "Pin an explicit version or immutable 40-char commit SHA.",
                    }
                )

            if pkg.startswith(("git+https://", "git+http://", "git+ssh://")):
                continue

            if norm in KNOWN_SLOPSQUAT_PACKAGES:
                findings.append(
                    {
                        "rule_id": "DEP-SLOP-001",
                        "severity": "high",
                        "ecosystem": ecosystem,
                        "package": pkg,
                        "spec": spec,
                        "file": rel,
                        "title": f"Known AI-hallucinated / slopsquat target package: {pkg}",
                        "detail": "Verify this package is legitimate and maintained by the intended publisher.",
                    }
                )
            else:
                typo_of = _find_typosquat(pkg, popular)
                if typo_of is not None:
                    findings.append(
                        {
                            "rule_id": "DEP-TYPO-001",
                            "severity": "high",
                            "ecosystem": ecosystem,
                            "package": pkg,
                            "spec": spec,
                            "file": rel,
                            "title": f"Potential typosquat package '{pkg}' (similar to '{typo_of}')",
                            "detail": f"Edit distance 1 or separator confusion with popular package '{typo_of}'.",
                        }
                    )

            if verify_registries and ecosystem in ("pypi", "npm"):
                exists = _check_registry_exists(ecosystem, pkg)
                if exists is False:
                    findings.append(
                        {
                            "rule_id": "DEP-NONEXISTENT-001",
                            "severity": "critical",
                            "ecosystem": ecosystem,
                            "package": pkg,
                            "spec": spec,
                            "file": rel,
                            "title": f"Package '{pkg}' returned HTTP 404 on {ecosystem} registry",
                            "detail": "Confirmed unregistered/hallucinated package name; do not install.",
                        }
                    )

    return findings, checked_count


def _should_fail(findings: list[dict[str, Any]], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK.get(str(f.get("severity", "info")), 0) >= threshold for f in findings)


# Conservative minimum safe version floors for commonly flagged legacy packages.
SAFE_UPGRADE_FLOORS: dict[tuple[str, str], tuple[str, str]] = {
    ("pypi", "urllib3"): ("2.2.2", "fixes decompression/proxy-auth advisories in <2.2.2"),
    ("pypi", "requests"): ("2.32.3", "fixes verify=False session leak in <2.32.0"),
    ("pypi", "pyyaml"): ("6.0.1", "modern safe_load default and Python 3.12+ wheel support"),
    ("pypi", "cryptography"): ("43.0.1", "fixes OpenSSL/PKCS12 advisories in older lines"),
    ("pypi", "jinja2"): ("3.1.4", "fixes template sandbox escapes in <3.1.4"),
    ("pypi", "pillow"): ("10.4.0", "fixes image parser memory safety issues in <10.4.0"),
    ("pypi", "flask"): ("3.0.3", "fixes Vary: Cookie session handling in older lines"),
    ("pypi", "django"): ("4.2.15", "LTS security baseline"),
    ("pypi", "pyjwt"): ("2.9.0", "strict algorithm enforcement baseline"),
    ("npm", "lodash"): ("4.17.21", "fixes prototype pollution in <4.17.21"),
    ("npm", "axios"): ("1.7.4", "fixes SSRF/prototype pollution advisories"),
    ("npm", "express"): ("4.21.0", "fixes query/sendFile advisories in <4.21.0"),
    ("npm", "jsonwebtoken"): ("9.0.2", "fixes key-type/algorithm bypass in <9.0.0"),
    ("npm", "minimist"): ("1.2.8", "fixes prototype pollution in <1.2.6"),
}


def _parse_ver_tuple(spec: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+(?:\.\d+){1,3})", spec or "")
    if not m:
        return None
    try:
        return tuple(int(p) for p in m.group(1).split("."))
    except ValueError:
        return None


def suggest_upgrade_hint(
    ecosystem: str,
    name: str,
    spec: str,
    *,
    locked_version: str | None = None,
) -> dict[str, str] | None:
    """Suggest the smallest safe version bump from floor table or unpinned lockfile state."""
    eco = ecosystem.strip().lower()
    norm = _norm_pkg(name)
    effective_ver = (locked_version or spec or "").strip()
    floor = SAFE_UPGRADE_FLOORS.get((eco, norm))
    if floor is not None:
        min_ver, reason = floor
        cur_t = _parse_ver_tuple(effective_ver)
        min_t = _parse_ver_tuple(min_ver)
        if cur_t is not None and min_t is not None and cur_t < min_t:
            op = "==" if eco == "pypi" else ""
            return {
                "current_spec": spec,
                "recommended_version": f"{op}{min_ver}",
                "action": "bump",
                "reason": reason,
            }
    if _is_unpinned_spec(spec):
        if locked_version:
            op = "==" if eco == "pypi" else ""
            return {
                "current_spec": spec,
                "recommended_version": f"{op}{locked_version}",
                "action": "pin-from-lockfile",
                "reason": "replace unpinned specifier with resolved lockfile version",
            }
        return {
            "current_spec": spec,
            "recommended_version": "",
            "action": "pin",
            "reason": "pin an explicit version or immutable commit SHA",
        }
    return None


def _parse_lockfile_snapshot(path: Path) -> dict[str, dict[str, Any]]:
    """Parse package-lock.json, uv.lock, or go.sum into {pkg: {version, registry_host, has_install_script}}."""
    low = path.name.lower()
    out: dict[str, dict[str, Any]] = {}
    if low.endswith(".json"):
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        pkgs = data.get("packages") if isinstance(data, dict) else None
        if isinstance(pkgs, dict):
            for k, meta in pkgs.items():
                if not k or not isinstance(meta, dict):
                    continue
                name = k.split("node_modules/")[-1]
                resolved = str(meta.get("resolved") or "")
                host = urllib.parse.urlparse(resolved).netloc.lower() if resolved.startswith(("http://", "https://")) else ""
                has_script = bool(meta.get("hasInstallScript"))
                out[name] = {"version": str(meta.get("version") or ""), "registry_host": host, "has_install_script": has_script}
        elif isinstance(data.get("dependencies"), dict):
            for name, meta in data["dependencies"].items():
                if isinstance(meta, dict):
                    resolved = str(meta.get("resolved") or "")
                    host = urllib.parse.urlparse(resolved).netloc.lower() if resolved.startswith(("http://", "https://")) else ""
                    out[str(name)] = {"version": str(meta.get("version") or ""), "registry_host": host, "has_install_script": False}
    elif low.endswith(".lock") and "uv" in low:
        data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
        for pkg in data.get("package", []):
            if not isinstance(pkg, dict) or not pkg.get("name"):
                continue
            src = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
            reg = str(src.get("registry") or src.get("url") or "")
            host = urllib.parse.urlparse(reg).netloc.lower() if reg.startswith(("http://", "https://")) else ""
            out[_norm_pkg(str(pkg["name"]))] = {"version": str(pkg.get("version") or ""), "registry_host": host, "has_install_script": False}
    elif low.endswith(".sum") or "go.sum" in low:
        for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            mod, ver = parts[0], parts[1].split("/go.mod")[0].lstrip("v")
            out[mod] = {"version": ver, "registry_host": "", "has_install_script": False}
    return out


def diff_lockfiles(old_path: Path, new_path: Path) -> list[dict[str, Any]]:
    """Detect version downgrades, registry host swaps, and newly added lifecycle install scripts."""
    old_map = _parse_lockfile_snapshot(old_path)
    new_map = _parse_lockfile_snapshot(new_path)
    findings: list[dict[str, Any]] = []
    for pkg in sorted(new_map.keys()):
        new_info = new_map[pkg]
        old_info = old_map.get(pkg)
        if old_info is not None:
            ov, nv = _parse_ver_tuple(old_info["version"]), _parse_ver_tuple(new_info["version"])
            if ov is not None and nv is not None and nv < ov:
                findings.append({
                    "rule_id": "DEP-DOWNGRADE-001",
                    "severity": "high",
                    "cwe": "CWE-494",
                    "package": pkg,
                    "file": new_path.name,
                    "title": f"Dependency downgrade detected: {pkg} {old_info['version']} -> {new_info['version']}",
                })
            if old_info["registry_host"] and new_info["registry_host"] and old_info["registry_host"] != new_info["registry_host"]:
                findings.append({
                    "rule_id": "DEP-REGISTRY-SWAP-001",
                    "severity": "critical",
                    "cwe": "CWE-829",
                    "package": pkg,
                    "file": new_path.name,
                    "title": f"Registry host swapped for {pkg}: {old_info['registry_host']} -> {new_info['registry_host']}",
                })
            if new_info["has_install_script"] and not old_info["has_install_script"]:
                findings.append({
                    "rule_id": "DEP-SCRIPT-ADD-001",
                    "severity": "high",
                    "cwe": "CWE-506",
                    "package": pkg,
                    "file": new_path.name,
                    "title": f"Lifecycle install script newly added for {pkg}@{new_info['version']}",
                })
        elif new_info["has_install_script"]:
            findings.append({
                "rule_id": "DEP-SCRIPT-ADD-001",
                "severity": "medium",
                "cwe": "CWE-506",
                "package": pkg,
                "file": new_path.name,
                "title": f"New dependency with lifecycle install script: {pkg}@{new_info['version']}",
            })
    return findings


def inspect_python_archive(archive_path: Path) -> list[dict[str, Any]]:
    """Offline static inspector for .whl / .tar.gz / .zip Python distributions (never extracts or executes)."""
    findings: list[dict[str, Any]] = []
    bin_exts = (".so", ".pyd", ".dll", ".exe", ".dylib", ".elf")

    def _check_entry(name: str, read_sample: Any) -> None:
        norm = name.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1].lower()
        if base.endswith(".pth"):
            raw = read_sample().decode("utf-8", errors="replace")
            has_exec = bool(re.search(r"\b(?:import\s+|exec\s*\(|eval\s*\(|subprocess)", raw))
            findings.append({
                "rule_id": "PKG-PTH-001",
                "severity": "critical" if has_exec else "medium",
                "cwe": "CWE-506",
                "file": f"{archive_path.name}:{norm}",
                "title": f".pth startup hook file in archive{' (executes code)' if has_exec else ''}: {norm}",
            })
        elif base.endswith(bin_exts) or (base.startswith(".") and base not in (".gitignore", ".gitattributes")):
            findings.append({
                "rule_id": "PKG-BIN-001",
                "severity": "medium",
                "cwe": "CWE-506",
                "file": f"{archive_path.name}:{norm}",
                "title": f"Unexpected binary or hidden file in archive: {norm}",
            })
        elif base == "setup.py":
            raw = read_sample().decode("utf-8", errors="replace")
            if re.search(r"\b(?:cmdclass|subprocess\.|os\.system|urllib\.request|exec\s*\()", raw):
                findings.append({
                    "rule_id": "PKG-CMDCLASS-001",
                    "severity": "high",
                    "cwe": "CWE-506",
                    "file": f"{archive_path.name}:{norm}",
                    "title": f"Suspicious install-time hook (cmdclass/subprocess/exec) in setup.py: {norm}",
                })

    low = archive_path.name.lower()
    if low.endswith((".whl", ".zip")):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                _check_entry(info.filename, lambda _i=info: zf.read(_i)[:65536])
    elif low.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")):
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                _check_entry(member.name, lambda _m=member: (tf.extractfile(_m).read(65536) if tf.extractfile(_m) else b""))
    else:
        raise ValueError(f"Unsupported archive format: {archive_path.name}")
    return findings


def audit_submodules(repo: Path) -> list[dict[str, Any]]:
    """Flag unpinned/modified git submodules and insecure HTTP submodule URLs."""
    import subprocess as _sp

    findings: list[dict[str, Any]] = []
    gm = repo / ".gitmodules"
    if gm.is_file():
        text = gm.read_text(encoding="utf-8", errors="replace")
        for idx, line in enumerate(text.splitlines(), start=1):
            m = re.search(r"^\s*url\s*=\s*(http://\S+|git://\S+)", line, re.IGNORECASE)
            if m:
                findings.append({
                    "rule_id": "SUBMOD-HTTP-001",
                    "severity": "high",
                    "cwe": "CWE-494",
                    "file": ".gitmodules",
                    "line": idx,
                    "title": f"Insecure non-HTTPS git submodule URL: {m.group(1)}",
                })
            if re.search(r"^\s*branch\s*=", line, re.IGNORECASE):
                findings.append({
                    "rule_id": "SUBMOD-UNPIN-001",
                    "severity": "medium",
                    "cwe": "CWE-829",
                    "file": ".gitmodules",
                    "line": idx,
                    "title": f"Submodule tracks floating branch instead of pinned commit SHA: {line.strip()}",
                })
    if (repo / ".git").exists():
        proc = _sp.run(["git", "submodule", "status"], cwd=repo, shell=False, text=True, capture_output=True, check=False)
        if proc.returncode == 0:
            for ln in proc.stdout.splitlines():
                if ln.startswith("+"):
                    findings.append({
                        "rule_id": "SUBMOD-MODIFIED-001",
                        "severity": "medium",
                        "cwe": "CWE-494",
                        "file": ".gitmodules",
                        "line": 1,
                        "title": f"Vendored submodule commit differs from recorded SHA: {ln.strip()}",
                    })
    return findings


def check_dependency_confusion(repo: Path, allowlist_path: Path) -> list[dict[str, Any]]:
    """Flag private internal package names declared without scoped registry protection or matching public ecosystems."""
    raw = json.loads(allowlist_path.read_text(encoding="utf-8-sig"))
    internal_pkgs: set[str] = set()
    if isinstance(raw, list):
        internal_pkgs = {_norm_pkg(str(x)) for x in raw if str(x).strip()}
    elif isinstance(raw, dict):
        for k in ("internal_packages", "packages"):
            if isinstance(raw.get(k), list):
                internal_pkgs.update(_norm_pkg(str(x)) for x in raw[k] if str(x).strip())
    if not internal_pkgs:
        return []

    findings: list[dict[str, Any]] = []
    # Check requirements.txt / pyproject.toml / package.json
    declared: list[tuple[str, str, str]] = []
    for req in sorted(repo.glob("requirements*.txt")):
        for name, _ in _parse_requirements_txt(req):
            declared.append(("pypi", name, req.name))
    pyp = repo / "pyproject.toml"
    if pyp.is_file():
        for name, _ in _parse_pyproject_toml(pyp):
            declared.append(("pypi", name, "pyproject.toml"))
    pkgj = repo / "package.json"
    if pkgj.is_file():
        for name, _ in _parse_package_json(pkgj):
            declared.append(("npm", name, "package.json"))

    for eco, name, src in declared:
        norm = _norm_pkg(name)
        if norm in internal_pkgs or (eco == "npm" and not name.startswith("@") and norm in internal_pkgs):
            findings.append({
                "rule_id": "DEP-CONFUSION-001",
                "severity": "critical",
                "cwe": "CWE-427",
                "ecosystem": eco,
                "package": name,
                "file": src,
                "title": f"Internal package '{name}' ({eco}) risks cross-ecosystem dependency confusion against public registry",
            })
    return findings


def hash_ast_shapes(repo: Path) -> list[dict[str, Any]]:
    """Hash normalized Python AST function shapes for vendored/renamed code-clone matching."""
    import ast as _ast
    import hashlib as _hl

    shapes: list[dict[str, Any]] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            full = Path(dirpath) / fn
            try:
                tree = _ast.parse(full.read_text(encoding="utf-8", errors="replace"))
            except (OSError, SyntaxError):
                continue
            rel = full.relative_to(repo).as_posix()
            for node in _ast.walk(tree):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                    tokens = [type(sub).__name__ for sub in _ast.walk(node)]
                    if len(tokens) < 6:
                        continue
                    digest = _hl.sha256("|".join(tokens).encode("utf-8")).hexdigest()[:16]
                    shapes.append({"file": rel, "function": node.name, "line": node.lineno, "shape_hash": digest})
    return shapes


def audit_build_scripts(repo: Path) -> list[dict[str, Any]]:
    """Inspect build.rs, setup.py, package.json postinstall, Makefile, CMakeLists.txt for egress/persistence."""
    findings: list[dict[str, Any]] = []
    targets = {"build.rs", "setup.py", "makefile", "cmakelists.txt"}
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        for fn in sorted(filenames):
            low = fn.lower()
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            rel = full.relative_to(repo).as_posix()
            if low in targets:
                txt = full.read_text(encoding="utf-8", errors="replace")
                if re.search(r"(?i)(?:\bcurl\b|\bwget\b|urllib\.request|requests\.get|reqwest::|FetchContent_Declare)", txt):
                    findings.append({"rule_id": "BUILD-EGRESS-001", "severity": "high", "cwe": "CWE-829", "file": rel, "title": f"Build script performs outbound network fetch: {rel}"})
                if re.search(r"(?i)(?:crontab|/etc/cron|LaunchAgents|HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run|systemctl\s+enable)", txt):
                    findings.append({"rule_id": "BUILD-PERSIST-001", "severity": "critical", "cwe": "CWE-506", "file": rel, "title": f"Build script configures OS persistence: {rel}"})
            elif low == "package.json":
                try:
                    data = json.loads(full.read_text(encoding="utf-8-sig"))
                    scripts = data.get("scripts") if isinstance(data, dict) else {}
                    if isinstance(scripts, dict):
                        for sname in ("preinstall", "install", "postinstall"):
                            cmd = str(scripts.get(sname) or "")
                            if re.search(r"(?i)(?:curl|wget|powershell|node\s+-e|base64)", cmd):
                                findings.append({"rule_id": "BUILD-EGRESS-001", "severity": "high", "cwe": "CWE-506", "file": rel, "title": f"Suspicious npm {sname} lifecycle script: {cmd[:80]}"})
                except (OSError, json.JSONDecodeError):
                    pass
    return findings


def compare_artifacts(old_path: Path, new_path: Path) -> list[dict[str, Any]]:
    """Reproducible-build comparator ignoring timestamps to flag injected files, changed contents, or stripped sigs."""
    import hashlib as _hl

    def _read_hashes(p: Path) -> dict[str, str]:
        out: dict[str, str] = {}
        low = p.name.lower()
        if low.endswith((".whl", ".zip")):
            with zipfile.ZipFile(p, "r") as zf:
                for info in zf.infolist():
                    if not info.is_dir():
                        out[info.filename.replace("\\", "/")] = _hl.sha256(zf.read(info)).hexdigest()
        else:
            with tarfile.open(p, "r:*") as tf:
                for m in tf.getmembers():
                    if m.isfile():
                        ef = tf.extractfile(m)
                        if ef is not None:
                            out[m.name.replace("\\", "/")] = _hl.sha256(ef.read()).hexdigest()
        return out

    old_h, new_h = _read_hashes(old_path), _read_hashes(new_path)
    findings: list[dict[str, Any]] = []
    for f in sorted(set(new_h) - set(old_h)):
        findings.append({"rule_id": "ART-INJECT-001", "severity": "high", "cwe": "CWE-494", "file": f, "title": f"Unexpected file added in rebuilt artifact: {f}"})
    for f in sorted(set(old_h) - set(new_h)):
        if f.lower().endswith((".sig", ".asc", ".pem", "record")):
            findings.append({"rule_id": "ART-SIG-STRIP-001", "severity": "critical", "cwe": "CWE-347", "file": f, "title": f"Signature/integrity file stripped from artifact: {f}"})
    for f in sorted(set(old_h) & set(new_h)):
        if old_h[f] != new_h[f]:
            findings.append({"rule_id": "ART-MOD-001", "severity": "medium", "cwe": "CWE-494", "file": f, "title": f"Non-reproducible content drift in artifact file: {f}"})
    return findings


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    parser = argparse.ArgumentParser(
        description="Offline-by-default slopsquatting, lockfile-diff, and wheel/sdist archive checker."
    )
    parser.add_argument("--repo", default="", help="Target repository directory.")
    parser.add_argument("--diff-lock", nargs=2, metavar=("OLD_LOCK", "NEW_LOCK"), help="Diff two lockfiles for downgrades, registry swaps, or new install scripts.")
    parser.add_argument("--inspect-archive", default="", help="Offline inspect a Python wheel (.whl) or sdist (.tar.gz/.zip) archive.")
    parser.add_argument("--audit-submodules", action="store_true", help="Check .gitmodules and vendored submodules for HTTP URLs, floating branches, or drift.")
    parser.add_argument("--audit-build-scripts", action="store_true", help="Inspect build.rs/setup.py/Makefile/CMakeLists.txt/postinstall for egress/persistence.")
    parser.add_argument("--compare-artifacts", nargs=2, metavar=("OLD_ART", "NEW_ART"), help="Compare two wheel/zip/tar artifacts ignoring timestamps.")
    parser.add_argument("--internal-allowlist", default="", help="JSON file listing private internal package names to check for dependency confusion.")
    parser.add_argument("--out", help="Optional output JSON report path.")
    parser.add_argument(
        "--verify-registries",
        action="store_true",
        help="Opt-in live HTTP check against PyPI/npm registries (5s timeout per package).",
    )
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=("none", "low", "medium", "high", "critical"),
        help="Exit 2 if any finding meets or exceeds this severity (default: none).",
    )
    args = parser.parse_args(argv)

    if args.diff_lock:
        old_p, new_p = Path(args.diff_lock[0]).resolve(), Path(args.diff_lock[1]).resolve()
        if not old_p.is_file() or not new_p.is_file():
            print(f"ERROR: lockfile not found: {old_p} or {new_p}", file=sys.stderr)
            return 1
        try:
            findings = diff_lockfiles(old_p, new_p)
        except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        payload = {"schema_version": SCHEMA_VERSION, "mode": "diff-lock", "old": old_p.name, "new": new_p.name, "finding_count": len(findings), "findings": findings}
        if args.out:
            out_path = Path(args.out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"LOCK_DIFF: old={old_p.name} new={new_p.name} findings={len(findings)}")
        return 2 if _should_fail(findings, args.fail_on) else 0

    if args.compare_artifacts:
        old_a, new_a = Path(args.compare_artifacts[0]).resolve(), Path(args.compare_artifacts[1]).resolve()
        if not old_a.is_file() or not new_a.is_file():
            print(f"ERROR: artifact not found: {old_a} or {new_a}", file=sys.stderr)
            return 1
        findings = compare_artifacts(old_a, new_a)
        payload = {"schema_version": SCHEMA_VERSION, "mode": "compare-artifacts", "finding_count": len(findings), "findings": findings}
        if args.out:
            out_path = Path(args.out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"ARTIFACT_DIFF: findings={len(findings)}")
        return 2 if _should_fail(findings, args.fail_on) else 0

    if args.inspect_archive:
        arch_p = Path(args.inspect_archive).resolve()
        if not arch_p.is_file():
            print(f"ERROR: archive not found: {arch_p}", file=sys.stderr)
            return 1
        try:
            findings = inspect_python_archive(arch_p)
        except (OSError, zipfile.BadZipFile, tarfile.TarError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        payload = {"schema_version": SCHEMA_VERSION, "mode": "inspect-archive", "archive": arch_p.name, "finding_count": len(findings), "findings": findings}
        if args.out:
            out_path = Path(args.out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"ARCHIVE_INSPECT: archive={arch_p.name} findings={len(findings)}")
        return 2 if _should_fail(findings, args.fail_on) else 0

    if not args.repo:
        print("ERROR: supply --repo, --diff-lock OLD NEW, or --inspect-archive PATH.", file=sys.stderr)
        return 1

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    findings, checked_count = scan_dependencies(repo, verify_registries=bool(args.verify_registries))
    if args.audit_submodules:
        findings.extend(audit_submodules(repo))
    if args.audit_build_scripts:
        findings.extend(audit_build_scripts(repo))
    if args.internal_allowlist:
        al_path = Path(args.internal_allowlist).resolve()
        if not al_path.is_file():
            print(f"ERROR: allowlist not found: {al_path}", file=sys.stderr)
            return 1
        findings.extend(check_dependency_confusion(repo, al_path))
    payload = {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "dependencies_checked": checked_count,
        "verify_registries": bool(args.verify_registries),
        "finding_count": len(findings),
        "findings": findings,
    }
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(
        f"DEP_CHECK: deps={checked_count} findings={len(findings)} "
        f"verify_registries={bool(args.verify_registries)}"
    )
    if _should_fail(findings, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

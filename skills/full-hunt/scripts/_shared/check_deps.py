#!/usr/bin/env python3
"""Offline-by-default slopsquatting, typosquatting, and version-pinning dependency checker."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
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


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    parser = argparse.ArgumentParser(
        description="Offline-by-default slopsquatting and typosquatting dependency checker."
    )
    parser.add_argument("--repo", required=True, help="Target repository directory.")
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

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    findings, checked_count = scan_dependencies(repo, verify_registries=bool(args.verify_registries))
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

"""Rule-pack loading, schema validation, compilation, file discovery, and scan cache helpers."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

SHARED_DIR = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "0.2.0"
RULE_PACKS_DIR = SHARED_DIR / "rule_packs"

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".appsec-cache",
        "tests",
        "test",
        "__tests__",
        "mocks",
        "fixtures",
        "benchmarks",
        "docs",
        "vendor",
        "node_modules",
        "evals",
    }
)
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_FILE_TIMEOUT_SEC = 5.0
CACHE_SCHEMA_VERSION = "1.0"

DEFAULT_TEST_FILE_GLOBS: tuple[str, ...] = (
    "*_test.js",
    "*.test.js",
    "*.test.jsx",
    "*.test.ts",
    "*.test.tsx",
    "*_test.ts",
    "*_test.go",
    "*_test.py",
    "test_*.py",
    "*.spec.*",
)

SYMBOL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]"),
)

CONFIG_EXTENSIONS = frozenset({".yml", ".yaml", ".json", ".tf", ".toml", ".ini", ".cfg"})
RAW_SCAN_RULE_IDS = frozenset({"AGENT-UNI-001"})

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

REQUIRED_RULE_KEYS = ("id", "title", "category", "default_severity", "file_globs", "pattern")


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(8192)
    except OSError:
        return True


def _matches_any_glob(rel_posix: str, globs: list[str] | tuple[str, ...]) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(name, g) for g in globs)


def _find_symbol(lines: list[str], zero_idx: int) -> str | None:
    for idx in range(zero_idx, -1, -1):
        for pat in SYMBOL_PATTERNS:
            m = pat.match(lines[idx])
            if m:
                return m.group(1)
    return None


def _collect_files(repo: Path, scope_path: str | None) -> list[str]:
    if scope_path:
        scope_data = json.loads(Path(scope_path).resolve().read_text(encoding="utf-8"))
        in_scope = scope_data.get("in_scope")
        if not isinstance(in_scope, list):
            raise ValueError("--scope JSON must contain an 'in_scope' array.")
        return sorted(str(p).replace("\\", "/").lstrip("./") for p in in_scope)
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in DEFAULT_EXCLUDED_DIRS)
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if not full.is_symlink():
                files.append(full.relative_to(repo).as_posix())
    return sorted(files)


def _compile_rule(rule: dict[str, Any], pack_name: str) -> dict[str, Any]:
    for req_key in REQUIRED_RULE_KEYS:
        if req_key not in rule or not rule[req_key]:
            raise ValueError(f"Rule in pack {pack_name!r} missing required field {req_key!r}")
    r_copy = dict(rule)
    r_copy["_pack"] = pack_name
    r_copy["_re"] = re.compile(r_copy["pattern"], re.MULTILINE)
    r_copy["_guard_re"] = (
        re.compile(r_copy["exclude_guard"], re.MULTILINE) if r_copy.get("exclude_guard") else None
    )
    return r_copy


def _load_rule_packs(packs_arg: str, plan_path: str | None) -> list[dict[str, Any]]:
    if packs_arg == "auto":
        if plan_path:
            plan = json.loads(Path(plan_path).resolve().read_text(encoding="utf-8"))
            pack_names = [str(p) for p in plan.get("selected_rule_packs", [])]
        else:
            pack_names = sorted(p.stem for p in RULE_PACKS_DIR.glob("*.json"))
    else:
        pack_names = [p.strip() for p in packs_arg.split(",") if p.strip()]

    rules: list[dict[str, Any]] = []
    for pname in pack_names:
        pack_file = RULE_PACKS_DIR / f"{pname}.json"
        if not pack_file.is_file():
            raise ValueError(f"Unknown rule pack: {pname!r} (expected {pack_file})")
        pack_rules = json.loads(pack_file.read_text(encoding="utf-8"))
        if not isinstance(pack_rules, list):
            raise ValueError(f"Rule pack {pname!r} must be a JSON array.")
        for r in pack_rules:
            rules.append(_compile_rule(r, pname))
    return rules


def _make_snippet(lines: list[str], line_idx: int, radius: int = 5) -> str:
    start = max(0, line_idx - radius)
    end = min(len(lines), line_idx + radius + 1)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))


def _rules_digest(rules: list[dict[str, Any]]) -> str:
    h = hashlib.sha256()
    for r in sorted(rules, key=lambda x: x["id"]):
        h.update(
            f"{r['id']}|{r['pattern']}|{r.get('exclude_guard') or ''}|{r.get('default_severity', '')}\n".encode("utf-8")
        )
    return h.hexdigest()[:16]


def _load_scan_cache(cache_dir: Path | None) -> dict[str, Any]:
    if cache_dir is None:
        return {}
    cfile = cache_dir / "scan-cache.json"
    if not cfile.is_file():
        return {}
    try:
        data = json.loads(cfile.read_text(encoding="utf-8"))
        if (
            isinstance(data, dict)
            and data.get("schema_version") == CACHE_SCHEMA_VERSION
            and isinstance(data.get("files"), dict)
        ):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _save_scan_cache(cache_dir: Path | None, rules_sig: str, files_map: dict[str, Any]) -> None:
    if cache_dir is None:
        return
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": CACHE_SCHEMA_VERSION, "rules_digest": rules_sig, "files": files_map}
        (cache_dir / "scan-cache.json").write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    except OSError:
        pass

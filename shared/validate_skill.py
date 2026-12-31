#!/usr/bin/env python3
"""Validate SKILL.md files against the AAIF Agent Skills Open Standard."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

ALLOWED_KEYS = frozenset(
    {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
)
NAME_PATTERN = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_LINES = 200
MAX_NAME_LEN = 64
MAX_DESC_LEN = 1024

SKILL_REL_REF_PATTERN = re.compile(r"(?<![A-Za-z0-9_./-])((?:scripts|references)/[A-Za-z0-9_./-]+)")
REPO_REL_REF_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_./-])((?:skills|shared)/[A-Za-z0-9_./-]+\.(?:py|md|json))"
)


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def parse_frontmatter(lines: list[str]) -> tuple[dict[str, Any], int, list[str]]:
    errors: list[str] = []
    if not lines or lines[0].strip() != "---":
        return {}, 0, ["missing opening '---' YAML frontmatter delimiter on line 1"]
    try:
        end_idx = lines.index("---", 1)
    except ValueError:
        return {}, 0, ["missing closing '---' YAML frontmatter delimiter"]

    data: dict[str, Any] = {}
    current_map_key: str | None = None

    for line_no, raw in enumerate(lines[1:end_idx], start=2):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()

        if indent >= 2 and current_map_key is not None:
            if ":" not in stripped:
                errors.append(f"line {line_no}: malformed nested metadata entry {raw!r}")
                continue
            sub_key, sub_val = stripped.split(":", 1)
            data[current_map_key][sub_key.strip()] = _strip_quotes(sub_val)
            continue

        if ":" not in stripped:
            errors.append(f"line {line_no}: malformed frontmatter line {raw!r}")
            current_map_key = None
            continue

        key, val = stripped.split(":", 1)
        key = key.strip()
        val = val.strip()

        if key in data:
            errors.append(f"line {line_no}: duplicate frontmatter key {key!r}")
            continue

        if val == "":
            data[key] = {}
            current_map_key = key
        else:
            data[key] = _strip_quotes(val)
            current_map_key = None

    return data, end_idx + 1, errors


def _check_relative_refs(body: str, skill_dir: Path, repo_root: Path) -> list[str]:
    errors: list[str] = []
    checked: set[str] = set()

    for match in SKILL_REL_REF_PATTERN.finditer(body):
        rel = match.group(1).rstrip(".,);:`'\"")
        if "<" in rel or "*" in rel or rel in checked:
            continue
        checked.add(rel)
        # Skip if part of a longer skills/<name>/scripts/... path checked below.
        start = match.start(1)
        prefix = body[max(0, start - 64) : start]
        if re.search(r"skills/[a-z0-9-]+/$", prefix):
            continue
        if not (skill_dir / rel).exists():
            errors.append(f"missing referenced skill-relative path: {rel}")

    for match in REPO_REL_REF_PATTERN.finditer(body):
        rel = match.group(1).rstrip(".,);:`'\"")
        if "<" in rel or "*" in rel or rel in checked:
            continue
        checked.add(rel)
        if skill_dir.name == "full-hunt" and rel.startswith("skills/") and not (repo_root / "skills").is_dir():
            continue
        if not (repo_root / rel).exists():
            errors.append(f"missing referenced repo-relative path: {rel}")

    return errors


def validate_skill_md(skill_md: Path, repo_root: Path) -> tuple[bool, dict[str, Any]]:
    skill_dir = skill_md.parent
    folder_name = skill_dir.name
    raw_text = skill_md.read_text(encoding="utf-8")
    lines = raw_text.splitlines()
    errors: list[str] = []

    if len(lines) >= MAX_LINES:
        errors.append(f"line count {len(lines)} must be < {MAX_LINES}")

    fm, body_start, parse_errors = parse_frontmatter(lines)
    errors.extend(parse_errors)

    fm_keys = list(fm.keys())
    unknown_keys = sorted(k for k in fm_keys if k not in ALLOWED_KEYS)
    if unknown_keys:
        errors.append(f"disallowed frontmatter key(s): {unknown_keys} (allowed: {sorted(ALLOWED_KEYS)})")

    name = fm.get("name")
    if not isinstance(name, str) or not (1 <= len(name) <= MAX_NAME_LEN):
        errors.append(f"'name' must be a string of length 1-{MAX_NAME_LEN}")
    else:
        if not NAME_PATTERN.fullmatch(name):
            errors.append(f"'name' {name!r} does not match {NAME_PATTERN.pattern!r}")
        if name != folder_name:
            errors.append(f"'name' {name!r} does not match parent folder {folder_name!r}")

    description = fm.get("description")
    if not isinstance(description, str) or not (1 <= len(description) <= MAX_DESC_LEN):
        errors.append(f"'description' must be a string of length 1-{MAX_DESC_LEN}")

    for str_key in ("license", "compatibility", "allowed-tools"):
        if str_key in fm and (not isinstance(fm[str_key], str) or not fm[str_key].strip()):
            errors.append(f"{str_key!r} must be a non-empty string")

    if "metadata" in fm:
        meta = fm["metadata"]
        if not isinstance(meta, dict) or not meta:
            errors.append("'metadata' must be a non-empty key-value mapping")
        else:
            for mk, mv in meta.items():
                if not isinstance(mk, str) or not isinstance(mv, str) or not mv.strip():
                    errors.append(f"'metadata.{mk}' must be a non-empty string value")

    body = "\n".join(lines[body_start:])
    if not body.strip():
        errors.append("SKILL.md body must be non-empty")
    else:
        errors.extend(_check_relative_refs(body, skill_dir, repo_root))

    info = {
        "skill": folder_name,
        "path": str(skill_md),
        "lines": len(lines),
        "frontmatter_keys": fm_keys,
        "errors": errors,
    }
    return len(errors) == 0, info


def discover_skill_files(target: Path) -> tuple[list[Path], Path]:
    resolved = target.resolve()
    if resolved.is_file() and resolved.name == "SKILL.md":
        repo_root = resolved.parents[2] if len(resolved.parents) >= 3 else resolved.parent
        return [resolved], repo_root
    if resolved.is_dir() and (resolved / "SKILL.md").is_file():
        repo_root = resolved.parents[1] if len(resolved.parents) >= 2 else resolved.parent
        return [resolved / "SKILL.md"], repo_root
    if resolved.is_dir():
        found = sorted(resolved.glob("*/SKILL.md"))
        repo_root = resolved.parent if resolved.name == "skills" else resolved
        return found, repo_root
    return [], resolved


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) > 1:
        print("Usage: python shared/validate_skill.py [skills_dir_or_skill_path]", file=sys.stderr)
        return 1

    default_skills_dir = Path(__file__).resolve().parents[1] / "skills"
    target = Path(args[0]) if args else default_skills_dir
    skill_files, repo_root = discover_skill_files(target)

    if not skill_files:
        print(f"FAIL: no SKILL.md files found under {target}", file=sys.stderr)
        return 1

    failed = 0
    for skill_md in skill_files:
        ok, info = validate_skill_md(skill_md, repo_root)
        keys_str = ", ".join(info["frontmatter_keys"])
        if ok:
            print(f"PASS: {info['skill']} ({info['lines']} lines) keys=[{keys_str}]")
        else:
            failed += 1
            print(f"FAIL: {info['skill']} ({info['lines']} lines) keys=[{keys_str}]")
            for err in info["errors"]:
                print(f"  - {err}")

    if failed:
        print(f"RESULT: {len(skill_files) - failed}/{len(skill_files)} skills passed")
        return 1
    print(f"RESULT: {len(skill_files)}/{len(skill_files)} skills passed AAIF validation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Zero-dependency privacy scrubber and leak checker for logs, reports, and findings JSON."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ENTROPY_THRESHOLD = 3.6
MIN_SECRET_LEN = 16

PEM_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

PRIVATE_IPV4_PATTERN = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)

SECRET_ASSIGN_PATTERN = re.compile(
    r"(?i)\b(token|secret|password|passwd|api_key|apikey|access_key|client_secret|private_key)\b"
    r"(\s*[:=]\s*)([\"']?)([^\s\"'`,;}\]]{16,})\3"
)

ORDINARY_IDENT_PATTERN = re.compile(r"^[a-z]+(?:[_-][a-z]+)+$")
CODE_FILE_SUFFIXES = (".py", ".md", ".json", ".txt", ".yml", ".yaml", ".js", ".ts", ".go", ".rs", ".toml", ".cfg", ".ini")

# Ordered so URI forms and specific token prefixes match before generic patterns.
REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "windows_file_uri",
        re.compile(r"file:///[A-Za-z]:/Users/[^/\\\s\"'<>|]+", re.IGNORECASE),
        "<USER_HOME>",
    ),
    (
        "windows_user_path_backslash",
        re.compile(r"(?<!\w)[A-Za-z]:\\{1,2}Users\\{1,2}[^\\/\s\"'<>|]+", re.IGNORECASE),
        "<USER_HOME>",
    ),
    (
        "windows_user_path_slash",
        re.compile(r"(?<!\w)[A-Za-z]:/Users/[^/\\\s\"'<>|]+", re.IGNORECASE),
        "<USER_HOME>",
    ),
    (
        "posix_user_path",
        re.compile(r"(?<![A-Za-z0-9_.-])/(?:Users|home)/[^/\\\s\"'<>|]+"),
        "<USER_HOME>",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "<REDACTED_GITHUB_TOKEN>",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "<REDACTED_AWS_KEY>",
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
        "<REDACTED_JWT>",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(Bearer\s+)(?!<REDACTED_)[A-Za-z0-9._~+/=-]{8,}"),
        r"\1<REDACTED_TOKEN>",
    ),
    (
        "api_key",
        re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
        "<REDACTED_API_KEY>",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "<REDACTED_EMAIL>",
    ),
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_valid_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _is_high_entropy_secret(value: str) -> bool:
    if len(value) < MIN_SECRET_LEN:
        return False
    if value.startswith(("<REDACTED_", "<USER_HOME")):
        return False
    if "/" in value or "\\" in value:
        return False
    if value.lower().endswith(CODE_FILE_SUFFIXES):
        return False
    if ORDINARY_IDENT_PATTERN.fullmatch(value):
        return False
    return _shannon_entropy(value) >= ENTROPY_THRESHOLD


def scrub_text(text: str) -> str:
    result = PEM_KEY_PATTERN.sub("<REDACTED_PRIVATE_KEY>", text)
    for _name, pattern, replacement in REDACTION_RULES:
        result = pattern.sub(replacement, result)

    def _replace_ipv4(match: re.Match[str]) -> str:
        val = match.group(0)
        return "<REDACTED_PRIVATE_IP>" if _is_valid_ipv4(val) else val

    result = PRIVATE_IPV4_PATTERN.sub(_replace_ipv4, result)

    def _replace_secret(match: re.Match[str]) -> str:
        key, sep, quote, val = match.groups()
        if _is_high_entropy_secret(val):
            return f"{key}{sep}{quote}<REDACTED_HIGH_ENTROPY_SECRET>{quote}"
        return match.group(0)

    result = SECRET_ASSIGN_PATTERN.sub(_replace_secret, result)
    return result


def detect_text_leaks(text: str) -> list[tuple[int, str]]:
    findings: list[tuple[int, str]] = []

    for pem_match in PEM_KEY_PATTERN.finditer(text):
        line_no = text.count("\n", 0, pem_match.start()) + 1
        findings.append((line_no, "pem_private_key"))

    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern, _replacement in REDACTION_RULES:
            if pattern.search(line) is not None:
                findings.append((line_no, name))
        for ip_match in PRIVATE_IPV4_PATTERN.finditer(line):
            if _is_valid_ipv4(ip_match.group(0)):
                findings.append((line_no, "private_ipv4"))
                break
        for sec_match in SECRET_ASSIGN_PATTERN.finditer(line):
            if _is_high_entropy_secret(sec_match.group(4)):
                findings.append((line_no, "high_entropy_secret"))
                break
    return findings


def _scrub_json_node(node: Any) -> Any:
    if isinstance(node, str):
        return scrub_text(node)
    if isinstance(node, list):
        return [_scrub_json_node(item) for item in node]
    if isinstance(node, dict):
        return {k: _scrub_json_node(v) for k, v in node.items()}
    return node


def _detect_json_leaks(node: Any, path: str = "$") -> list[tuple[str, str]]:
    leaks: list[tuple[str, str]] = []
    if isinstance(node, str):
        if PEM_KEY_PATTERN.search(node) is not None:
            leaks.append((path, "pem_private_key"))
        for name, pattern, _replacement in REDACTION_RULES:
            if pattern.search(node) is not None:
                leaks.append((path, name))
        for ip_match in PRIVATE_IPV4_PATTERN.finditer(node):
            if _is_valid_ipv4(ip_match.group(0)):
                leaks.append((path, "private_ipv4"))
                break
        for sec_match in SECRET_ASSIGN_PATTERN.finditer(node):
            if _is_high_entropy_secret(sec_match.group(4)):
                leaks.append((path, "high_entropy_secret"))
                break
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            leaks.extend(_detect_json_leaks(item, f"{path}[{idx}]"))
    elif isinstance(node, dict):
        for key, value in node.items():
            leaks.extend(_detect_json_leaks(value, f"{path}.{key}"))
    return leaks


def _looks_like_finding(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and "schema_version" in obj
        and "evidence" in obj
        and "scrubbed" in obj
    )


def _set_scrubbed_flag(data: Any, value: bool) -> Any:
    if _looks_like_finding(data):
        updated = dict(data)
        updated["scrubbed"] = value
        return updated
    if isinstance(data, list):
        return [_set_scrubbed_flag(item, value) if _looks_like_finding(item) else item for item in data]
    return data


def _write_output(text: str, input_path: Path, output_arg: str | None, in_place: bool) -> None:
    if in_place:
        tmp_path = input_path.with_name(input_path.name + ".scrubtmp")
        tmp_path.write_text(text, encoding="utf-8")
        os.replace(tmp_path, input_path)
    elif output_arg:
        out_path = Path(output_arg)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scrub local paths, tokens, keys, private IPs, secrets, and emails."
    )
    parser.add_argument("input", help="Path to text/markdown file or JSON file.")
    parser.add_argument("--json", action="store_true", help="Parse and scrub as JSON (single object or array).")
    parser.add_argument("--check", action="store_true", help="Read-only check; exit 1 if any leak pattern is found.")
    parser.add_argument("--output", help="Write scrubbed output to this path (default: stdout).")
    parser.add_argument("--in-place", action="store_true", help="Atomically overwrite the input file.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.output and args.in_place:
        print("ERROR: use either --output or --in-place, not both.", file=sys.stderr)
        return 1

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"ERROR: file not found: {input_path}", file=sys.stderr)
        return 1

    try:
        raw_text = input_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: could not read {input_path}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            print(f"ERROR: invalid JSON in {input_path}: {exc}", file=sys.stderr)
            return 1

        if args.check:
            leaks = _detect_json_leaks(parsed)
            if leaks:
                print(f"LEAKS FOUND: {input_path} ({len(leaks)} hit(s)):")
                for json_path, category in leaks:
                    print(f"  - {json_path}: {category}")
                return 1
            print(f"CLEAN: {input_path} (0 leaks)")
            return 0

        scrubbed_data = _scrub_json_node(parsed)
        scrubbed_data = _set_scrubbed_flag(scrubbed_data, False)
        post_leaks = _detect_json_leaks(scrubbed_data)
        serialized_check = detect_text_leaks(json.dumps(scrubbed_data, indent=2))
        if post_leaks or serialized_check:
            print(f"ERROR: leaks remained after scrubbing {input_path}; keeping scrubbed=false.", file=sys.stderr)
            for json_path, category in post_leaks:
                print(f"  - {json_path}: {category}", file=sys.stderr)
            for line_no, category in serialized_check:
                print(f"  - line {line_no}: {category}", file=sys.stderr)
            return 1

        scrubbed_data = _set_scrubbed_flag(scrubbed_data, True)
        rendered = json.dumps(scrubbed_data, indent=2) + "\n"
        _write_output(rendered, input_path, args.output, args.in_place)
        return 0

    if args.check:
        leaks = detect_text_leaks(raw_text)
        if leaks:
            print(f"LEAKS FOUND: {input_path} ({len(leaks)} hit(s)):")
            for line_no, category in leaks:
                print(f"  - line {line_no}: {category}")
            return 1
        print(f"CLEAN: {input_path} (0 leaks)")
        return 0

    scrubbed = scrub_text(raw_text)
    post_leaks = detect_text_leaks(scrubbed)
    if post_leaks:
        print(f"ERROR: leaks remained after scrubbing {input_path}:", file=sys.stderr)
        for line_no, category in post_leaks:
            print(f"  - line {line_no}: {category}", file=sys.stderr)
        return 1

    _write_output(scrubbed, input_path, args.output, args.in_place)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

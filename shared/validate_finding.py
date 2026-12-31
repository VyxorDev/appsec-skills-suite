#!/usr/bin/env python3
"""Zero-dependency validator for finding records against finding-schema.json."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent / "finding-schema.json"


def _json_type_matches(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return False


def _json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def validate_value(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate a JSON value against the subset of Draft 2020-12 used by finding-schema.json."""
    errors: list[str] = []

    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = expected_type if isinstance(expected_type, list) else [expected_type]
        if not any(_json_type_matches(value, t) for t in allowed_types):
            expected_label = " | ".join(allowed_types)
            errors.append(f"{path}: expected type {expected_label}, got {_json_type_name(value)}")
            return errors

    if "enum" in schema and value not in schema["enum"]:
        allowed = ", ".join(repr(item) for item in schema["enum"])
        errors.append(f"{path}: invalid value {value!r}; expected one of [{allowed}]")

    if isinstance(value, str):
        min_length = schema.get("minLength")
        if min_length is not None and len(value) < min_length:
            errors.append(f"{path}: string length {len(value)} is less than minLength {min_length}")
        pattern = schema.get("pattern")
        if pattern is not None and re.search(pattern, value) is None:
            errors.append(f"{path}: value {value!r} does not match pattern {pattern!r}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        if minimum is not None and value < minimum:
            errors.append(f"{path}: value {value} is less than minimum {minimum}")

    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for req_key in schema.get("required", []):
            if req_key not in value:
                errors.append(f"{path}: missing required key {req_key!r}")

        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in properties:
                    errors.append(f"{path}: unexpected key {key!r}")

        for key, prop_schema in properties.items():
            if key in value:
                errors.extend(validate_value(value[key], prop_schema, f"{path}.{key}"))

    if isinstance(value, list):
        item_schema = schema.get("items")
        if item_schema is not None:
            for idx, item in enumerate(value):
                errors.extend(validate_value(item, item_schema, f"{path}[{idx}]"))

        if schema.get("uniqueItems"):
            seen: list[str] = []
            for idx, item in enumerate(value):
                encoded = json.dumps(item, sort_keys=True)
                if encoded in seen:
                    errors.append(f"{path}[{idx}]: duplicate item {item!r}")
                else:
                    seen.append(encoded)

    return errors


def validate_finding(record: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    errors = validate_value(record, schema, path)
    if isinstance(record, dict) and isinstance(record.get("target"), dict):
        line_start = record["target"].get("line_start")
        line_end = record["target"].get("line_end")
        if (
            isinstance(line_start, int)
            and not isinstance(line_start, bool)
            and isinstance(line_end, int)
            and not isinstance(line_end, bool)
            and line_end < line_start
        ):
            errors.append(
                f"{path}.target.line_end: {line_end} is less than line_start {line_start}"
            )
    return errors


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) == 1 and args[0] in ("-h", "--help"):
        print("Usage: python validate_finding.py <path-to-json>")
        print("Validate a finding object or array against finding-schema.json.")
        return 0
    if len(args) != 1:
        print("Usage: python shared/validate_finding.py <path-to-json>", file=sys.stderr)
        return 1

    target_path = Path(args[0])
    if not target_path.is_file():
        print(f"FAIL: file not found: {target_path}", file=sys.stderr)
        return 1

    try:
        schema = load_json(DEFAULT_SCHEMA_PATH)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: could not load schema {DEFAULT_SCHEMA_PATH}: {exc}", file=sys.stderr)
        return 1

    try:
        data = load_json(target_path)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: invalid JSON in {target_path}: {exc}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    if isinstance(data, dict):
        count = 1
        all_errors.extend(validate_finding(data, schema, "$"))
    elif isinstance(data, list):
        count = len(data)
        if count == 0:
            all_errors.append("$: array must contain at least one finding record")
        for idx, item in enumerate(data):
            all_errors.extend(validate_finding(item, schema, f"$[{idx}]"))
    else:
        print(
            f"FAIL: {target_path}: top-level JSON must be an object or array, "
            f"got {_json_type_name(data)}",
            file=sys.stderr,
        )
        return 1

    if all_errors:
        print(f"FAIL: {target_path} ({len(all_errors)} error(s)):")
        for err in all_errors:
            print(f"  - {err}")
        return 1

    label = "finding" if count == 1 else "findings"
    print(f"PASS: {target_path} ({count} {label} validated against {DEFAULT_SCHEMA_PATH.name})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

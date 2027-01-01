#!/usr/bin/env python3
"""Zero-dependency SPDX license inventory and copyleft risk scanner."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures"})

LICENSE_TIERS: dict[str, str] = {
    "MIT": "permissive",
    "Apache-2.0": "permissive",
    "BSD-2-Clause": "permissive",
    "BSD-3-Clause": "permissive",
    "ISC": "permissive",
    "MPL-2.0": "weak-copyleft",
    "LGPL-2.1-only": "weak-copyleft",
    "LGPL-3.0-only": "weak-copyleft",
    "GPL-2.0-only": "strong-copyleft",
    "GPL-3.0-only": "strong-copyleft",
    "AGPL-3.0-only": "strong-copyleft",
}

LICENSE_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AGPL-3.0-only", re.compile(r"GNU AFFERO GENERAL PUBLIC LICENSE[\s\S]{0,120}?Version 3", re.IGNORECASE)),
    ("GPL-3.0-only", re.compile(r"GNU GENERAL PUBLIC LICENSE[\s\S]{0,120}?Version 3", re.IGNORECASE)),
    ("GPL-2.0-only", re.compile(r"GNU GENERAL PUBLIC LICENSE[\s\S]{0,120}?Version 2", re.IGNORECASE)),
    ("LGPL-3.0-only", re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE[\s\S]{0,120}?Version 3", re.IGNORECASE)),
    ("LGPL-2.1-only", re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE[\s\S]{0,120}?Version 2\.1", re.IGNORECASE)),
    ("MPL-2.0", re.compile(r"Mozilla Public License Version 2\.0", re.IGNORECASE)),
    ("Apache-2.0", re.compile(r"Apache License[\s\S]{0,80}?Version 2\.0", re.IGNORECASE)),
    ("MIT", re.compile(r"Permission is hereby granted, free of charge, to any person obtaining a copy", re.IGNORECASE)),
    ("ISC", re.compile(r"Permission to use, copy, modify, and/or distribute this software for any purpose", re.IGNORECASE)),
    ("BSD-3-Clause", re.compile(r"Neither the name of[\s\S]{0,200}?may be used to endorse or promote", re.IGNORECASE)),
    ("BSD-2-Clause", re.compile(r"Redistribution and use in source and binary forms, with or without", re.IGNORECASE)),
)

SPDX_COMMENT_RE = re.compile(r"SPDX-License-Identifier\s*:\s*([A-Za-z0-9.\-+]+)")


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _detect_license_text(text: str) -> str:
    for spdx, pat in LICENSE_SIGNATURES:
        if pat.search(text):
            return spdx
    return "UNKNOWN"


def _load_policy(policy_path: Path | None, deny_csv: str | None) -> tuple[set[str], bool]:
    deny: set[str] = set()
    warn_unknown = True
    if policy_path and policy_path.is_file():
        data = tomllib.loads(policy_path.read_text(encoding="utf-8-sig"))
        lic = data.get("licenses", {})
        if isinstance(lic, dict):
            if isinstance(lic.get("deny"), list):
                deny.update(str(x).strip() for x in lic["deny"] if str(x).strip())
            if isinstance(lic.get("warn_unknown"), bool):
                warn_unknown = lic["warn_unknown"]
    if deny_csv:
        deny.update(x.strip() for x in deny_csv.split(",") if x.strip())
    return deny, warn_unknown


def audit_licenses(
    repo: Path,
    deny: set[str],
    warn_unknown: bool = True,
) -> dict[str, Any]:
    inventory: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []

    # Root LICENSE files
    root_found = False
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
        p = repo / name
        if p.is_file():
            root_found = True
            spdx = _detect_license_text(p.read_text(encoding="utf-8", errors="replace"))
            inventory.append({"source": name, "license": spdx, "tier": LICENSE_TIERS.get(spdx, "proprietary/unknown")})

    if not root_found and warn_unknown:
        findings.append({"rule_id": "LIC-UNKNOWN-001", "severity": "low", "source": "repo", "license": "UNKNOWN", "title": "No root LICENSE file detected"})

    # package.json / pyproject.toml / Cargo.toml / SPDX headers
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
            try:
                if low == "package.json":
                    data = json.loads(full.read_text(encoding="utf-8-sig"))
                    lic_val = data.get("license")
                    if isinstance(lic_val, str) and lic_val.strip():
                        inventory.append({"source": rel, "license": lic_val.strip(), "tier": LICENSE_TIERS.get(lic_val.strip(), "proprietary/unknown")})
                elif low == "pyproject.toml":
                    data = tomllib.loads(full.read_text(encoding="utf-8-sig"))
                    lic_val = data.get("project", {}).get("license")
                    if isinstance(lic_val, str) and lic_val.strip():
                        inventory.append({"source": rel, "license": lic_val.strip(), "tier": LICENSE_TIERS.get(lic_val.strip(), "proprietary/unknown")})
                    elif isinstance(lic_val, dict) and isinstance(lic_val.get("text"), str):
                        inventory.append({"source": rel, "license": lic_val["text"].strip(), "tier": LICENSE_TIERS.get(lic_val["text"].strip(), "proprietary/unknown")})
                elif low == "cargo.toml":
                    data = tomllib.loads(full.read_text(encoding="utf-8-sig"))
                    lic_val = data.get("package", {}).get("license")
                    if isinstance(lic_val, str) and lic_val.strip():
                        inventory.append({"source": rel, "license": lic_val.strip(), "tier": LICENSE_TIERS.get(lic_val.strip(), "proprietary/unknown")})
                elif full.suffix.lower() in {".py", ".js", ".ts", ".go", ".rs", ".c", ".h"}:
                    head = full.read_text(encoding="utf-8", errors="replace")[:1024]
                    m = SPDX_COMMENT_RE.search(head)
                    if m:
                        lic_id = m.group(1)
                        inventory.append({"source": rel, "license": lic_id, "tier": LICENSE_TIERS.get(lic_id, "proprietary/unknown")})
            except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError):
                continue

    for item in inventory:
        lic_id = item["license"]
        if lic_id in deny:
            findings.append(
                {"rule_id": "LIC-DENY-001", "severity": "high", "source": item["source"], "license": lic_id, "title": f"Denied license '{lic_id}' found in {item['source']}"}
            )
        elif lic_id == "UNKNOWN" and warn_unknown:
            findings.append(
                {"rule_id": "LIC-UNKNOWN-001", "severity": "low", "source": item["source"], "license": lic_id, "title": f"Unrecognized license in {item['source']}"}
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "repo": repo.name,
        "inventory_count": len(inventory),
        "inventory": inventory,
        "finding_count": len(findings),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Offline SPDX license and copyleft risk scanner.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--policy", help="Optional .appsec.toml policy file path.")
    parser.add_argument("--deny", help="Comma-separated SPDX identifiers to deny.")
    parser.add_argument("--out", help="Optional output JSON report path.")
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

    policy_path = Path(args.policy).resolve() if args.policy else (repo / ".appsec.toml")
    deny, warn_unknown = _load_policy(policy_path, args.deny)
    report = audit_licenses(repo, deny=deny, warn_unknown=warn_unknown)

    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"LICENSES: items={report['inventory_count']} findings={report['finding_count']}")
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

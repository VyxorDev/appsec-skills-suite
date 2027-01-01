#!/usr/bin/env python3
"""SLSA v1.0 / in-toto Statement v1 provenance and CycloneDX 1.7 VEX generator."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_subjects(artifact: Path) -> list[dict[str, Any]]:
    subjects: list[dict[str, Any]] = []
    if artifact.is_file():
        subjects.append({"name": artifact.name, "digest": {"sha256": _sha256_file(artifact)}})
    elif artifact.is_dir():
        for dirpath, dirnames, filenames in os.walk(artifact, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if not full.is_symlink():
                    rel = full.relative_to(artifact).as_posix()
                    subjects.append({"name": rel, "digest": {"sha256": _sha256_file(full)}})
    return subjects


def build_provenance(
    artifact: Path,
    builder_id: str,
    commit: str,
    repo_uri: str,
) -> dict[str, Any]:
    subjects = _collect_subjects(artifact)
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    invocation_seed = f"{builder_id}|{repo_uri}|{commit}|{json.dumps(subjects, sort_keys=True)}"
    invocation_id = str(uuid.uuid5(uuid.NAMESPACE_URL, invocation_seed))
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://appsec-skills-suite.local/build/v1",
                "externalParameters": {
                    "repository": repo_uri,
                    "commit": commit,
                },
                "resolvedDependencies": [
                    {"uri": f"git+{repo_uri}", "digest": {"gitCommit": commit}}
                ]
                if repo_uri and commit
                else [],
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {
                    "invocationId": invocation_id,
                    "startedOn": now_iso,
                    "finishedOn": now_iso,
                },
            },
        },
    }


def build_vex(
    scan_data: dict[str, Any],
    product_name: str,
    deterministic: bool = False,
) -> dict[str, Any]:
    suppressed = scan_data.get("suppressed", [])
    vulns: list[dict[str, Any]] = []
    for entry in suppressed if isinstance(suppressed, list) else []:
        if not isinstance(entry, dict):
            continue
        rule_id = str(entry.get("rule_id", "UNKNOWN"))
        rel_file = str(entry.get("file", "")).replace("\\", "/")
        reason = str(entry.get("reason", "")).strip() or "suppressed in baseline or inline directive"
        stype = str(entry.get("suppression_type", "inline"))
        state = "not_affected" if stype in ("inline", "known") else "in_triage"
        justification = "code_not_reachable" if state == "not_affected" else None
        analysis: dict[str, Any] = {"state": state, "detail": reason}
        if justification:
            analysis["justification"] = justification
        vulns.append(
            {
                "id": rule_id,
                "analysis": analysis,
                "affects": [{"ref": f"file:{rel_file}" if rel_file else f"product:{product_name}"}],
            }
        )

    if deterministic:
        basis = hashlib.sha256(json.dumps(vulns, sort_keys=True).encode("utf-8")).hexdigest()
        serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'appsec-vex:{basis}')}"
    else:
        serial = f"urn:uuid:{uuid.uuid4()}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {"component": {"type": "application", "name": product_name}},
        "vulnerabilities": vulns,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Generate SLSA v1.0 provenance or CycloneDX 1.7 VEX.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_prov = sub.add_parser("provenance", help="Emit in-toto Statement v1 / SLSA v1.0 provenance.")
    p_prov.add_argument("--artifact", required=True, help="Artifact file or directory.")
    p_prov.add_argument("--out", required=True, help="Output provenance JSON path.")
    p_prov.add_argument("--builder-id", required=True, help="Builder URI.")
    p_prov.add_argument("--commit", default="", help="Git commit SHA.")
    p_prov.add_argument("--repo-uri", default="", help="Repository URI.")

    p_vex = sub.add_parser("vex", help="Convert scan_rules.py suppressed findings to CycloneDX 1.7 VEX.")
    p_vex.add_argument("--scan-json", required=True, help="Input scan_rules.py output JSON.")
    p_vex.add_argument("--out", required=True, help="Output CycloneDX 1.7 VEX JSON path.")
    p_vex.add_argument("--product-name", required=True, help="Logical product name.")
    p_vex.add_argument("--deterministic", action="store_true", help="Emit deterministic UUID5 serialNumber.")

    args = parser.parse_args(argv)

    if args.command == "provenance":
        artifact = Path(args.artifact).resolve()
        if not artifact.exists():
            print(f"ERROR: artifact not found: {artifact}", file=sys.stderr)
            return 1
        stmt = build_provenance(artifact, args.builder_id, args.commit, args.repo_uri)
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(stmt, indent=2) + "\n", encoding="utf-8")
        print(f"PROVENANCE: subjects={len(stmt['subject'])} out={out_path}")
        return 0

    scan_path = Path(args.scan_json).resolve()
    if not scan_path.is_file():
        print(f"ERROR: scan JSON not found: {scan_path}", file=sys.stderr)
        return 1
    scan_data = json.loads(scan_path.read_text(encoding="utf-8-sig"))
    vex = build_vex(scan_data, args.product_name, deterministic=bool(args.deterministic))
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(vex, indent=2) + "\n", encoding="utf-8")
    print(f"VEX: vulnerabilities={len(vex['vulnerabilities'])} out={out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

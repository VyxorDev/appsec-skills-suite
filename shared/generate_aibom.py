#!/usr/bin/env python3
"""Zero-dependency CycloneDX 1.7 (ECMA-424 2nd Ed.) AI/ML-BOM generator."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_VERSION = "2.8.0"
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"})
SCAN_EXTS = frozenset({".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".yml", ".yaml", ".json", ".toml", ".md"})
MCP_CONFIG_NAMES = frozenset({"mcp.json", ".mcp.json", "mcp_config.json", "claude_desktop_config.json"})

MODEL_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("openai", "text-generation", re.compile(r"\b((?:gpt-[45][a-z0-9.-]*)|o[13](?:-(?:mini|pro|preview))?)\b", re.IGNORECASE)),
    ("anthropic", "text-generation", re.compile(r"\b(claude-(?:3|3\.5|3\.7|4|opus|sonnet|haiku)[a-z0-9.-]*)\b", re.IGNORECASE)),
    ("google", "text-generation", re.compile(r"\b(gemini-(?:1\.5|2\.0|2\.5|3)[a-z0-9.-]*)\b", re.IGNORECASE)),
    ("open-weights", "text-generation", re.compile(r"\b((?:llama-?3|mistral|deepseek|qwen)[a-z0-9._-]*)\b", re.IGNORECASE)),
)

AI_SDKS: frozenset[str] = frozenset(
    {"openai", "anthropic", "google-genai", "google.genai", "langchain", "llamaindex", "llama_index", "mcp", "transformers", "torch", "vllm", "litellm"}
)

IMPORT_RE = re.compile(r"^\s*(?:from|import)\s+(openai|anthropic|google\.genai|langchain|llama_index|mcp|transformers|torch|vllm|litellm)\b", re.MULTILINE)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _safe_ref(prefix: str, name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]", "-", name.lower()).strip("-")
    return f"{prefix}:{slug or 'unknown'}"


def generate_aibom(
    repo: Path,
    deterministic: bool = False,
    include_tests: bool = False,
) -> dict[str, Any]:
    model_occ: dict[str, list[dict[str, Any]]] = {}
    model_task: dict[str, str] = {}
    sdk_occ: dict[str, list[dict[str, Any]]] = {}
    services: list[dict[str, Any]] = []
    unsafe_artifacts: list[dict[str, str]] = []
    unsafe_model_exts = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".bin"}

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            low = fname.lower()
            rel = full.relative_to(repo).as_posix()
            ext = full.suffix.lower()

            # Flag unsafe pickle/PyTorch weight artifacts (prefer safetensors / weights_only=True)
            if ext in unsafe_model_exts and not low.endswith("requirements.bin"):
                unsafe_artifacts.append({
                    "rule_id": "ASI-MODEL-001",
                    "severity": "high" if ext in (".pkl", ".pickle", ".pt", ".ckpt", ".joblib") else "medium",
                    "file": rel,
                    "extension": ext,
                    "recommendation": "Convert weights to .safetensors or ensure torch.load(..., weights_only=True).",
                })

            # Discover MCP server definitions (command/endpoint metadata ONLY — NEVER env secrets!)
            if low in MCP_CONFIG_NAMES:
                try:
                    data = json.loads(full.read_text(encoding="utf-8-sig"))
                    servers = data.get("mcpServers") if isinstance(data, dict) else None
                    if isinstance(servers, dict):
                        for sname in sorted(servers.keys()):
                            srv = servers[sname]
                            if not isinstance(srv, dict):
                                continue
                            endpoints: list[str] = []
                            if isinstance(srv.get("url"), str):
                                endpoints.append(srv["url"])
                            elif isinstance(srv.get("command"), str):
                                endpoints.append(f"stdio://{srv['command']}")
                            services.append(
                                {
                                    "bom-ref": _safe_ref("mcp-service", sname),
                                    "name": sname,
                                    "endpoints": endpoints,
                                    "properties": [
                                        {"name": "source", "value": rel},
                                        {"name": "has_env_vars", "value": str(bool(srv.get("env"))).lower()},
                                    ],
                                }
                            )
                except (OSError, json.JSONDecodeError):
                    pass
                continue

            # Discover AI SDKs from manifests
            if low == "pyproject.toml":
                try:
                    tdata = tomllib.loads(full.read_text(encoding="utf-8-sig"))
                    for dep in tdata.get("project", {}).get("dependencies", []):
                        pkg = re.split(r"[<>=!~;\[\s]", str(dep).strip(), 1)[0].lower()
                        if pkg in AI_SDKS:
                            sdk_occ.setdefault(pkg, []).append({"location": rel, "line": 1})
                except (OSError, tomllib.TOMLDecodeError):
                    pass
            elif low == "package.json":
                try:
                    pdata = json.loads(full.read_text(encoding="utf-8-sig"))
                    for sec in ("dependencies", "devDependencies"):
                        for pkg in (pdata.get(sec) or {}).keys():
                            pl = str(pkg).lower()
                            if pl in AI_SDKS or pl.startswith("@modelcontextprotocol/"):
                                sdk_occ.setdefault(pl, []).append({"location": rel, "line": 1})
                except (OSError, json.JSONDecodeError):
                    pass
            elif low.startswith("requirements") and low.endswith(".txt"):
                try:
                    for idx, raw in enumerate(full.read_text(encoding="utf-8-sig", errors="replace").splitlines(), start=1):
                        pkg = re.split(r"[<>=!~;\[\s#]", raw.strip(), 1)[0].lower()
                        if pkg in AI_SDKS:
                            sdk_occ.setdefault(pkg, []).append({"location": rel, "line": idx})
                except OSError:
                    pass

            if full.suffix.lower() not in SCAN_EXTS:
                continue
            if fname == "generate_aibom.py":
                continue

            text = full.read_text(encoding="utf-8", errors="replace")
            if full.suffix.lower() == ".py":
                for im in IMPORT_RE.finditer(text):
                    sdk = im.group(1).lower()
                    line_no = text.count("\n", 0, im.start()) + 1
                    sdk_occ.setdefault(sdk, []).append({"location": rel, "line": line_no})

            for idx, line in enumerate(text.splitlines(), start=1):
                for _provider, task, pat in MODEL_PATTERNS:
                    for mm in pat.finditer(line):
                        mname = mm.group(1).lower()
                        model_occ.setdefault(mname, []).append({"location": rel, "line": idx})
                        model_task[mname] = task

    components: list[dict[str, Any]] = []
    dep_refs: list[str] = []

    for mname in sorted(model_occ.keys()):
        bref = _safe_ref("model", mname)
        dep_refs.append(bref)
        components.append(
            {
                "type": "machine-learning-model",
                "bom-ref": bref,
                "name": mname,
                "modelCard": {"modelParameters": {"task": model_task[mname]}},
                "evidence": {"occurrences": model_occ[mname]},
            }
        )

    for sdk in sorted(sdk_occ.keys()):
        bref = _safe_ref("sdk", sdk)
        dep_refs.append(bref)
        components.append(
            {
                "type": "library",
                "bom-ref": bref,
                "name": sdk,
                "evidence": {"occurrences": sdk_occ[sdk]},
            }
        )

    services.sort(key=lambda s: (s["bom-ref"], s["name"]))
    for svc in services:
        dep_refs.append(svc["bom-ref"])

    root_ref = _safe_ref("app", repo.name)
    if deterministic:
        basis = hashlib.sha256(
            json.dumps({"components": components, "services": services}, sort_keys=True).encode("utf-8")
        ).hexdigest()
        serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'appsec-aibom:{basis}')}"
        timestamp = "1970-01-01T00:00:00Z"
    else:
        serial = f"urn:uuid:{uuid.uuid4()}"
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "lifecycles": [{"phase": "pre-build"}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "appsec-skills-suite",
                        "version": TOOL_VERSION,
                    }
                ]
            },
            "component": {"type": "application", "bom-ref": root_ref, "name": repo.name},
        },
        "components": components,
        "services": services,
        "dependencies": [{"ref": root_ref, "dependsOn": sorted(set(dep_refs))}],
        "model_safety_warnings": unsafe_artifacts,
    }


def diff_sboms(old_bom: dict[str, Any], new_bom: dict[str, Any]) -> dict[str, Any]:
    """Compare two CycloneDX 1.7 BOMs for added, removed, upgraded packages and license shifts."""
    def _index(bom: dict[str, Any]) -> dict[str, dict[str, str]]:
        idx: dict[str, dict[str, str]] = {}
        for comp in bom.get("components", []) if isinstance(bom, dict) else []:
            if not isinstance(comp, dict) or not comp.get("name"):
                continue
            key = str(comp.get("purl") or f"{comp.get('type', 'library')}:{comp['name']}").split("@", 1)[0]
            lic_list: list[str] = []
            for lic in comp.get("licenses", []) or []:
                if isinstance(lic, dict):
                    inner = lic.get("license") if isinstance(lic.get("license"), dict) else {}
                    val = str(inner.get("id") or inner.get("name") or lic.get("expression") or "").strip()
                    if val:
                        lic_list.append(val)
            idx[key] = {
                "name": str(comp["name"]),
                "version": str(comp.get("version") or ""),
                "license": ",".join(sorted(set(lic_list))),
            }
        return idx

    old_idx, new_idx = _index(old_bom), _index(new_bom)
    added = [new_idx[k] for k in sorted(set(new_idx) - set(old_idx))]
    removed = [old_idx[k] for k in sorted(set(old_idx) - set(new_idx))]
    upgraded: list[dict[str, str]] = []
    license_changes: list[dict[str, str]] = []
    for k in sorted(set(old_idx) & set(new_idx)):
        o, n = old_idx[k], new_idx[k]
        if o["version"] != n["version"]:
            upgraded.append({"name": n["name"], "from": o["version"], "to": n["version"]})
        if o["license"] != n["license"]:
            license_changes.append({"name": n["name"], "from": o["license"] or "unknown", "to": n["license"] or "unknown"})
    return {
        "schema_version": "1.0.0",
        "added_count": len(added),
        "removed_count": len(removed),
        "upgraded_count": len(upgraded),
        "license_change_count": len(license_changes),
        "added": added,
        "removed": removed,
        "upgraded": upgraded,
        "license_changes": license_changes,
    }


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.7 AI/ML-BOM or diff two SBOMs.")
    parser.add_argument("--repo", default="", help="Target repository directory.")
    parser.add_argument("--diff-sbom", nargs=2, metavar=("OLD_BOM", "NEW_BOM"), help="Compare two CycloneDX BOM JSON files.")
    parser.add_argument("--out", default="", help="Output JSON path.")
    parser.add_argument("--deterministic", action="store_true", help="Emit byte-identical deterministic JSON.")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/ and tests/ directories.")
    args = parser.parse_args(argv)

    if args.diff_sbom:
        old_p, new_p = Path(args.diff_sbom[0]).resolve(), Path(args.diff_sbom[1]).resolve()
        if not old_p.is_file() or not new_p.is_file():
            print(f"ERROR: SBOM file not found: {old_p} or {new_p}", file=sys.stderr)
            return 1
        diff = diff_sboms(
            json.loads(old_p.read_text(encoding="utf-8-sig")),
            json.loads(new_p.read_text(encoding="utf-8-sig")),
        )
        if args.out:
            out_path = Path(args.out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(diff, indent=2) + "\n", encoding="utf-8")
        print(
            f"SBOM_DIFF: added={diff['added_count']} removed={diff['removed_count']} "
            f"upgraded={diff['upgraded_count']} license_changes={diff['license_change_count']}"
        )
        return 0

    if not args.repo or not args.out:
        print("ERROR: supply --repo and --out, or --diff-sbom OLD NEW.", file=sys.stderr)
        return 1

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    bom = generate_aibom(repo, deterministic=bool(args.deterministic), include_tests=bool(args.include_tests))
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    print(f"AIBOM: components={len(bom['components'])} services={len(bom['services'])} out={out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""CycloneDX 1.7 Cryptography Bill of Materials (CBOM) & PQC readiness scanner."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EXCLUDED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", "vendor", "fixtures", "evals", "tests", "test"})
SCAN_EXTENSIONS = frozenset({".py", ".js", ".ts", ".go", ".java", ".rs", ".c", ".conf", ".yml", ".yaml", ".json", ".pem"})

CRYPTO_PATTERNS: tuple[tuple[str, str, str, int, str, str | None, str | None, str], ...] = (
    # (name, asset_type, primitive, nist_q_level, regex, finding_rule, severity, cwe)
    ("RSA", "algorithm", "pke", 0, r"\b(?:RSA|generate_private_key|RSA_generate_key|PKCS1v15)\b", None, "medium", "CWE-327"),
    ("ECDSA", "algorithm", "signature", 0, r"\b(?:ECDSA|SECP256R1|SECP384R1|elliptic\.P256)\b", None, "medium", "CWE-327"),
    ("ECDH", "algorithm", "key-agree", 0, r"\b(?:ECDH|X25519|P-256)\b", None, "medium", "CWE-327"),
    ("DSA", "algorithm", "signature", 0, r"\bDSA_generate_key\b|\bdsa\.generate_private_key\b", None, "medium", "CWE-327"),
    ("Ed25519", "algorithm", "signature", 0, r"\bEd25519\b", None, "medium", "CWE-327"),
    ("MD5", "algorithm", "hash", 0, r"(?i)\b(?:hashlib\.md5|createHash\(\s*[\"']md5[\"']|crypto\.md5|MD5\.New)\b", "CBOM-BROKEN-001", "high", "CWE-328"),
    ("SHA-1", "algorithm", "hash", 0, r"(?i)\b(?:hashlib\.sha1|createHash\(\s*[\"']sha1[\"']|sha1\.New)\b", "CBOM-BROKEN-001", "high", "CWE-328"),
    ("DES", "algorithm", "block-cipher", 0, r"(?i)\b(?:DES3|3DES|TripleDES|DES\.new|Cipher\.getInstance\(\s*[\"']DES)\b", "CBOM-BROKEN-001", "high", "CWE-327"),
    ("RC4", "algorithm", "stream-cipher", 0, r"(?i)\b(?:ARC4|RC4)\b", "CBOM-BROKEN-001", "high", "CWE-327"),
    ("AES-ECB", "algorithm", "block-cipher", 0, r"(?i)(?:AES\.MODE_ECB|AES/ECB|aes-\d+-ecb)", "CBOM-BROKEN-001", "high", "CWE-327"),
    ("TLSv1.0/1.1", "protocol", "tls", 0, r"(?i)\b(?:TLSv1(?:\.1)?|SSLv[23]|PROTOCOL_TLSv1(?:_1)?)\b", "CBOM-TLS-001", "high", "CWE-327"),
    ("ML-KEM", "algorithm", "kem", 3, r"\b(?:ML-KEM|KYBER(?:512|768|1024)?)\b", None, "info", ""),
    ("ML-DSA", "algorithm", "signature", 3, r"\b(?:ML-DSA|DILITHIUM[235]?)\b", None, "info", ""),
    ("SLH-DSA", "algorithm", "signature", 3, r"\b(?:SLH-DSA|SPHINCS\+)\b", None, "info", ""),
    ("AES-256-GCM", "algorithm", "ae", 1, r"(?i)(?:AES-256-GCM|aes-256-gcm|AESGCM\(|AES/GCM)", None, "info", ""),
    ("SHA-384", "algorithm", "hash", 2, r"(?i)\b(?:hashlib\.sha384|SHA-384|sha384)\b", None, "info", ""),
    ("SHA-512", "algorithm", "hash", 3, r"(?i)\b(?:hashlib\.sha512|SHA-512|sha512)\b", None, "info", ""),
)

RSA_KEY_SIZE_RE = re.compile(r"key_size\s*=\s*(\d+)")


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def generate_cbom(
    repo: Path,
    deterministic: bool = False,
    include_tests: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    occurrences: dict[str, list[dict[str, Any]]] = {}
    meta: dict[str, tuple[str, str, int]] = {}
    findings: list[dict[str, Any]] = []

    compiled = [(n, at, pr, ql, re.compile(rx), fr, sev, cwe) for n, at, pr, ql, rx, fr, sev, cwe in CRYPTO_PATTERNS]

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        if not include_tests:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in EXCLUDED_DIRS)
        else:
            dirnames[:] = sorted(d for d in dirnames if d.lower() not in {".git", "__pycache__", "node_modules"})
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink() or full.suffix.lower() not in SCAN_EXTENSIONS:
                continue
            rel = full.relative_to(repo).as_posix()
            if not include_tests and rel.lower().startswith("evals/fixtures/"):
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()
            is_self_scanner = fname == "generate_cbom.py"
            in_pattern_table = False
            for idx, line in enumerate(lines, start=1):
                if is_self_scanner:
                    if line.startswith("CRYPTO_PATTERNS"):
                        in_pattern_table = True
                        continue
                    if in_pattern_table:
                        if line.startswith(")"):
                            in_pattern_table = False
                        continue
                for name, asset_type, primitive, q_level, regex, f_rule, sev, cwe in compiled:
                    if regex.search(line) is None:
                        continue
                    # Ignore usedforsecurity=False for non-crypto MD5/SHA1
                    if name in ("MD5", "SHA-1") and "usedforsecurity=False" in line.replace(" ", ""):
                        continue
                    occurrences.setdefault(name, []).append({"location": rel, "line": idx})
                    meta[name] = (asset_type, primitive, q_level)

                    if name == "RSA":
                        km = RSA_KEY_SIZE_RE.search(line)
                        if km and int(km.group(1)) < 2048:
                            findings.append(
                                {
                                    "rule_id": "CBOM-WEAK-001",
                                    "severity": "high",
                                    "cwe": "CWE-326",
                                    "title": f"Weak RSA key size ({km.group(1)} bits < 2048)",
                                    "file": rel,
                                    "line": idx,
                                    "algorithm": name,
                                }
                            )
                    elif f_rule is not None:
                        findings.append(
                            {
                                "rule_id": f_rule,
                                "severity": sev,
                                "cwe": cwe,
                                "title": f"Weak or deprecated cryptography detected: {name}",
                                "file": rel,
                                "line": idx,
                                "algorithm": name,
                            }
                        )

    components: list[dict[str, Any]] = []
    q_vuln = 0
    broken = 0
    pqc_ready = 0
    for name in sorted(occurrences.keys()):
        asset_type, primitive, q_level = meta[name]
        bom_ref = f"crypto:{name.lower().replace('/', '-')}"
        crypto_props: dict[str, Any] = {
            "assetType": asset_type,
        }
        if asset_type == "algorithm":
            crypto_props["algorithmProperties"] = {
                "primitive": primitive,
                "nistQuantumSecurityLevel": q_level,
            }
        else:
            crypto_props["protocolProperties"] = {"type": primitive}

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": name,
                "cryptoProperties": crypto_props,
                "evidence": {"occurrences": occurrences[name]},
            }
        )
        if q_level == 0:
            q_vuln += 1
        else:
            pqc_ready += 1

    broken = sum(1 for f in findings if f["rule_id"] in ("CBOM-BROKEN-001", "CBOM-TLS-001", "CBOM-WEAK-001"))

    if deterministic:
        basis = hashlib.sha256(json.dumps(components, sort_keys=True).encode("utf-8")).hexdigest()
        serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'appsec-cbom:{basis}')}"
    else:
        serial = f"urn:uuid:{uuid.uuid4()}"

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": repo.name},
            "properties": [
                {"name": "quantum_vulnerable_count", "value": str(q_vuln)},
                {"name": "broken_crypto_count", "value": str(broken)},
                {"name": "pqc_ready_count", "value": str(pqc_ready)},
            ],
        },
        "components": components,
    }
    return cbom, findings


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.7 CBOM and PQC readiness findings.")
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument("--out", required=True, help="Output path for CycloneDX 1.7 CBOM JSON.")
    parser.add_argument("--findings-out", help="Optional output path for security findings JSON.")
    parser.add_argument("--deterministic", action="store_true", help="Emit deterministic UUID5 serialNumber.")
    parser.add_argument("--include-tests", action="store_true", help="Include evals/fixtures/ and test dirs.")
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

    cbom, findings = generate_cbom(repo, deterministic=bool(args.deterministic), include_tests=bool(args.include_tests))
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(cbom, indent=2) + "\n", encoding="utf-8")

    if args.findings_out:
        f_out = Path(args.findings_out).resolve()
        f_out.parent.mkdir(parents=True, exist_ok=True)
        f_out.write_text(
            json.dumps({"schema_version": SCHEMA_VERSION, "finding_count": len(findings), "findings": findings}, indent=2) + "\n",
            encoding="utf-8",
        )

    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    print(
        f"CBOM: components={len(cbom['components'])} quantum_vuln={props['quantum_vulnerable_count']} "
        f"broken={props['broken_crypto_count']} pqc_ready={props['pqc_ready_count']}"
    )
    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

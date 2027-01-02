#!/usr/bin/env python3
"""Adversarial eval suite for C/C++ & FFI shim rule pack (c_ffi_memory.json)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCAN_RULES = REPO_ROOT / "shared" / "scan_rules.py"
TARGET_PROFILER = REPO_ROOT / "shared" / "target_profiler.py"
PACK_FILE = REPO_ROOT / "shared" / "rule_packs" / "c_ffi_memory.json"
VALIDATE_FINDING = REPO_ROOT / "shared" / "validate_finding.py"
EXPORT_SARIF = REPO_ROOT / "shared" / "export_sarif.py"

REQUIRED_RULE_KEYS = (
    "id",
    "title",
    "default_severity",
    "confidence",
    "cwe",
    "owasp",
    "description",
    "remediation",
    "pattern",
    "file_globs",
)

# True-positive C/FFI snippets keyed by expected rule ID.
VULN_CASES: dict[str, tuple[str, str]] = {
    "CFFI-BUF-001": (
        "buf.c",
        "void f(char *dst, const char *src) {\n    strcpy(dst, src);\n}\n",
    ),
    "CFFI-BUF-002": (
        "scan.c",
        "void f(char *name) {\n    scanf(\"%s\", name);\n}\n",
    ),
    "CFFI-FMT-001": (
        "fmt.c",
        "#include <stdio.h>\nvoid f(const char *msg) {\n    printf(msg);\n}\n",
    ),
    "CFFI-CMD-001": (
        "cmd.c",
        "#include <stdlib.h>\nint f(const char *cmd) {\n    return system(cmd);\n}\n",
    ),
    "CFFI-STACK-001": (
        "stack.c",
        "void f(int n) {\n    char *p = (char *)alloca(n);\n    (void)p;\n}\n",
    ),
    "CFFI-ALLOC-001": (
        "alloc.c",
        "#include <stdlib.h>\nvoid *f(size_t count, size_t sz) {\n    return malloc(count * sz);\n}\n",
    ),
    "CFFI-ALLOC-002": (
        "realloc.c",
        "#include <stdlib.h>\nvoid f(void *ptr, size_t n) {\n    ptr = realloc(ptr, n);\n    (void)ptr;\n}\n",
    ),
    "CFFI-CRYPTO-001": (
        "ct.c",
        "#include <string.h>\nint f(const unsigned char *hmac, const unsigned char *tag) {\n    return memcmp(hmac, tag, 32);\n}\n",
    ),
    "CFFI-ZERO-001": (
        "zero.c",
        "#include <string.h>\nvoid f(unsigned char *priv_key, size_t n) {\n    memset(priv_key, 0, n);\n}\n",
    ),
    "CFFI-PRNG-001": (
        "prng.c",
        "#include <stdlib.h>\nint f(void) {\n    return rand();\n}\n",
    ),
    "CFFI-MEM-001": (
        "copy.c",
        "#include <string.h>\nvoid f(char *dst, const char *src) {\n    memcpy(dst, src, strlen(src));\n}\n",
    ),
    "CFFI-MEM-002": (
        "sizeof_ptr.c",
        "#include <string.h>\nvoid f(void *dst, const void *src) {\n    memcpy(dst, src, sizeof(char *));\n}\n",
    ),
    "CFFI-TLS-001": (
        "tls.c",
        "void f(void *ctx) {\n    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n}\n",
    ),
}

# Hardened negative C11 shim fixture (must trigger 0 findings).
HARDENED_SHIM_C = """\
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Comments mentioning strcpy(a, b) or SSL_VERIFY_NONE or rand() must be ignored. */
int hardened_shim_ops(
    const uint8_t *hmac_a,
    const uint8_t *hmac_b,
    size_t len,
    uint8_t *priv_key,
    void *ctx,
    const char *msg,
    size_t count,
    size_t elem_sz,
    void *buf
) {
    char out[64];
    int n = snprintf(out, sizeof(out), "%s", msg);
    if (n < 0 || (size_t)n >= sizeof(out)) {
        return -1;
    }

    char scanned[32];
    if (sscanf(out, "%31s", scanned) != 1) {
        return -1;
    }

    if (CRYPTO_memcmp(hmac_a, hmac_b, len) != 0) {
        OPENSSL_cleanse(priv_key, len);
        return -1;
    }

    if (elem_sz != 0 && count > SIZE_MAX / elem_sz) {
        return -1;
    }
    void *alloc = malloc(count * elem_sz);
    if (!alloc) {
        return -1;
    }
    void *tmp = realloc(buf, 128);
    if (!tmp) {
        free(alloc);
        return -1;
    }
    buf = tmp;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    unsigned char rnd[16];
    RAND_bytes(rnd, sizeof(rnd));

    memset(out, 0, sizeof(out));
    OPENSSL_cleanse(priv_key, len);
    free(alloc);
    return 0;
}
"""


def _scan_dir(repo_dir: Path, out_json: Path, emit_findings: Path | None = None) -> dict:
    cmd = [
        sys.executable,
        str(SCAN_RULES),
        "--repo",
        str(repo_dir),
        "--packs",
        "c_ffi_memory",
        "--include-tests",
        "--out",
        str(out_json),
    ]
    if emit_findings is not None:
        cmd.extend(["--emit-findings", str(emit_findings)])
    proc = subprocess.run(cmd, cwd=REPO_ROOT, text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"scan_rules failed: {proc.stderr or proc.stdout}")
    return json.loads(out_json.read_text(encoding="utf-8"))


def main() -> int:
    # 1. Schema completeness on rule pack
    rules = json.loads(PACK_FILE.read_text(encoding="utf-8"))
    assert 10 <= len(rules) <= 14, f"Expected 10-14 rules, got {len(rules)}"
    rule_ids = [r["id"] for r in rules]
    assert set(rule_ids) == set(VULN_CASES.keys()), f"Mismatch: {set(rule_ids) ^ set(VULN_CASES.keys())}"
    for r in rules:
        for k in REQUIRED_RULE_KEYS:
            assert r.get(k), f"Rule {r.get('id')} missing required key {k}"
    print(f"PASS: c_ffi_memory.json defines {len(rules)} rules with complete metadata")

    with tempfile.TemporaryDirectory(prefix="appsec-cffi-eval-") as tmp:
        tmp_dir = Path(tmp)

        # 2. Target profiler auto-activates c_ffi_memory on C/C++/FFI repos
        c_repo = tmp_dir / "c_repo"
        c_repo.mkdir()
        (c_repo / "shim.c").write_text("int ok(void) { return 0; }\n", encoding="utf-8")
        plan_out = tmp_dir / "audit-plan.json"
        p_prof = subprocess.run(
            [sys.executable, str(TARGET_PROFILER), "--repo", str(c_repo), "--out", str(plan_out)],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        assert p_prof.returncode == 0, p_prof.stderr
        plan = json.loads(plan_out.read_text(encoding="utf-8"))
        assert "c-ffi" in plan["archetypes"], plan["archetypes"]
        assert "c_ffi_memory" in plan["selected_rule_packs"], plan["selected_rule_packs"]
        print("PASS: target_profiler auto-activates c_ffi_memory for C/C++/FFI repos")

        # 3. True positives (100% recall) + schema/SARIF validation
        tp = 0
        fn = 0
        for rule_id, (fname, code) in VULN_CASES.items():
            case_dir = tmp_dir / f"tp_{rule_id}"
            case_dir.mkdir()
            (case_dir / fname).write_text(code, encoding="utf-8")
            out_json = tmp_dir / f"tp_{rule_id}.json"
            findings_json = tmp_dir / f"tp_{rule_id}_findings.json"
            res = _scan_dir(case_dir, out_json, emit_findings=findings_json)
            hits = {c["rule_id"] for c in res["candidates"]}
            if rule_id in hits:
                tp += 1
            else:
                fn += 1
                print(f"FAIL TP: {rule_id} not triggered (observed={sorted(hits)})", file=sys.stderr)

            # Validate emitted finding schema
            vf = subprocess.run(
                [sys.executable, str(VALIDATE_FINDING), str(findings_json)],
                cwd=REPO_ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
            assert vf.returncode == 0, f"validate_finding failed for {rule_id}: {vf.stderr or vf.stdout}"

        # Export SARIF on last emitted findings file
        sarif_out = tmp_dir / "cffi.sarif"
        es = subprocess.run(
            [sys.executable, str(EXPORT_SARIF), "--input", str(tmp_dir / "tp_CFFI-TLS-001_findings.json"), "--output", str(sarif_out)],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        assert es.returncode == 0, es.stderr
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert "external/cwe/cwe-295" in sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
        print("PASS: emitted findings pass schema validation and SARIF 2.1.0 export with CWE tags")

        # 4. Hardened negative C11 shim fixture (0 false positives)
        neg_dir = tmp_dir / "neg_hardened"
        neg_dir.mkdir()
        (neg_dir / "hardened_shim.c").write_text(HARDENED_SHIM_C, encoding="utf-8")
        neg_res = _scan_dir(neg_dir, tmp_dir / "neg.json")
        fp = len(neg_res["candidates"])
        if fp > 0:
            print(f"FAIL FP on hardened shim: {json.dumps(neg_res['candidates'], indent=2)}", file=sys.stderr)

        recall = (tp / (tp + fn)) * 100.0 if (tp + fn) else 0.0
        precision = (tp / (tp + fp)) * 100.0 if (tp + fp) else 0.0
        print(f"CFFI_EVAL: TP={tp} FN={fn} FP={fp} Recall={recall:.1f}% Precision={precision:.1f}%")
        assert fn == 0 and fp == 0, f"Expected 100% recall and precision, got fn={fn}, fp={fp}"

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

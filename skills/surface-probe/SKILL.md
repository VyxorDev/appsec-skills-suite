---
name: surface-probe
description: Perform strictly passive, read-only HTTP security-posture checks (security headers, Set-Cookie flags, CORS reflection, server banners) and static OpenAPI/Swagger JSON audits. Use when inspecting an authorized web/API URL or OpenAPI spec. Do NOT use for active fuzzing, brute-forcing, exploit delivery, or unauthorized remote scanning.
license: MIT
compatibility: "Requires Python 3.11+ (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "2.0.0"
---

# surface-probe

Runs passive, authorized-only posture checks on web/API endpoints and static OpenAPI/Swagger JSON specs.

## Small-Model Execution Steps

### 1. Passive HTTP Posture Check
Loopback hosts (`localhost`, `127.0.0.1`, `::1`) run automatically. Any other host **requires explicit `--authorized`** or the script exits `2`.

```bash
python skills/surface-probe/scripts/probe_surface.py probe-http --url <http_or_https_url> [--authorized] --timeout 5 --out <audit_dir>/probe.json --emit-findings <audit_dir>/leads-http.json
```

**STOP:** If exit code is `2` (authorization required) or non-zero, stop and report the exact stderr.

### 2. Static OpenAPI / Swagger Audit
```bash
python skills/surface-probe/scripts/probe_surface.py audit-openapi --spec <openapi.json> --out <audit_dir>/api-audit.json --emit-findings <audit_dir>/leads-api.json
```

**STOP:** If exit code != `0`, stop and report the exact stderr.

### 3. Validate Emitted Findings
```bash
python shared/validate_finding.py <audit_dir>/leads-http.json
python shared/validate_finding.py <audit_dir>/leads-api.json
```

Load [references/web-api-checklist.md](references/web-api-checklist.md) only when triaging subtle header/CORS/cookie exceptions.

## Hard Safety & Anti-Hallucination Gates

- Strictly passive `GET` and `OPTIONS` only — never send destructive methods, auth brute-force attempts, or fuzz payloads.
- Never bypass the non-loopback `--authorized` guard.
- Keep emitted findings at `status: "lead"` and `scrubbed: false` until verified and scrubbed via `repro-forge`.

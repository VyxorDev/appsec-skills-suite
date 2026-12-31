---
name: repro-forge
description: Minimize failing reproducers, scrub local paths, tokens, private keys, private IPs, high-entropy secrets, and emails from crash logs or findings JSON, and draft concise GitHub Issues or private Security Advisories. Use when preparing sanitized bug reports. Do NOT use for broad codebase scanning, patch-variant diffing, or exploit chaining.
license: MIT
compatibility: "Requires Python 3.11+ (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "2.0.0"
---

# repro-forge

Produces minimal, verified, privacy-scrubbed reports and schema-valid JSON handoffs.

## Small-Model Execution Steps

### 1. Minimize & Verify Reproducer
Shrink the failing input to the smallest deterministic case that reproduces the issue. If a required runtime or tool is missing, **STOP** and report the blocker.

### 2. Scrub & Run Mandatory Leak Check
```bash
python skills/repro-forge/scripts/scrub.py --json <audit_dir>/findings-triaged.json --output <audit_dir>/findings-scrubbed.json
python skills/repro-forge/scripts/scrub.py --check --json <audit_dir>/findings-scrubbed.json
```
**STOP:** If `--check` exits != `0`, stop and inspect reported leak categories before proceeding.

### 3. Schema & Stage Gate
```bash
python shared/validate_finding.py <audit_dir>/findings-scrubbed.json
python shared/check_gates.py --stage scrub --dir <audit_dir>
```
**STOP:** Both commands must exit `0` before exporting SARIF or drafting a report.

### 4. Draft Final Deliverable (Load Only One Template)
- Public non-security bug: [references/github-issue-template.md](references/github-issue-template.md)
- Security vulnerability: [references/security-advisory-template.md](references/security-advisory-template.md)

Scrub the drafted markdown too: `python skills/repro-forge/scripts/scrub.py --check <report.md>`.

## Hard Privacy & Anti-Hallucination Gate

- Never set `"scrubbed": true` manually — let `scrub.py --json` set it after verification.
- Never paste raw logs with local paths, tokens, keys, private IPs, or emails into a report.

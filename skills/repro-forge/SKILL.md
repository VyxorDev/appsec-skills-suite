---
name: repro-forge
description: Minimize failing reproducers via delta-debugging, scrub local paths, tokens, private keys, private IPs, high-entropy secrets, and emails from crash logs or findings JSON, and draft concise GitHub Issues or private Security Advisories. Use when preparing verified bug reports or sanitized finding handoffs. Do NOT use for broad codebase scanning, patch-variant diffing, or exploit chaining.
license: MIT
compatibility: "Requires Python 3.11+ (zero external dependencies)"
metadata:
  author: "VyxorDev"
  version: "1.0.0"
---

# repro-forge

Turns verified failures and upstream finding records into minimal, sanitized, maintainer-ready bug reports or private security advisories.

## Workflow

### 1. Intake
Accept one of:
- A raw crash log or failing CLI command
- An upstream findings JSON file (`leads-variants.json`, `leads-boundary.json`, or `chains.json`)

### 2. Delta-Minimization Loop
Iteratively shrink the failing input file, CLI flags, or snippet to the smallest deterministic case that still triggers the bug:
- Remove one chunk/flag at a time and re-run to confirm the failure persists.
- Record what was stripped so the final reproducer is clearly minimal.

### 3. Hard Verification Gate
Run the minimized reproducer and capture the real exit code and output.
- If required build tools, runtimes, or OS dependencies are missing, **STOP** and report the exact blocker instead of guessing.
- Never upgrade a record to `status: "verified"` without executing the minimized reproducer.

### 4. Mandatory Privacy Scrub Gate
Scrub both the finding JSON and the drafted report before sharing, then verify zero leaks remain:

```bash
python skills/repro-forge/scripts/scrub.py --json <findings.json> --output <scrubbed-findings.json>
python skills/repro-forge/scripts/scrub.py <draft-report.md> --output <scrubbed-report.md>
python skills/repro-forge/scripts/scrub.py --check --json <scrubbed-findings.json>
python skills/repro-forge/scripts/scrub.py --check <scrubbed-report.md>
```

Both `--check` commands must exit `0`. The scrubber covers user paths, URI paths, GitHub/AWS/JWT/Bearer/API tokens, PEM private keys, RFC1918 private IPs, high-entropy secret assignments, and emails.

### 5. Schema Gate & Progressive Disclosure Output
Validate the scrubbed findings JSON (must exit `0`):

```bash
python shared/validate_finding.py <scrubbed-findings.json>
```

Load **only** the template matching the deliverable:
- Public non-security bugs: [references/github-issue-template.md](references/github-issue-template.md)
- Security vulnerabilities: [references/security-advisory-template.md](references/security-advisory-template.md)

Do not load both templates unless both deliverables are explicitly requested.

## Hard Anti-Hallucination & Privacy Gate

- Never paste raw logs containing local home directories, tokens, keys, private IPs, or private emails into a report.
- Never set `"scrubbed": true` manually — let `scrub.py --json` flip it only after passing its internal leak check and confirming `scrub.py --check` exits `0`.
- Never fabricate stack traces, exit codes, affected versions, or benchmark numbers.

## References

- [references/github-issue-template.md](references/github-issue-template.md) — zero-slop public bug report template
- [references/security-advisory-template.md](references/security-advisory-template.md) — private vulnerability disclosure template

# Private Security Advisory Template

Load this template **only** for security vulnerabilities shared privately with maintainers. Confirm `scrub.py --check` exits `0` before sending.

## Summary
`<1-2 sentences: vulnerability class, affected component, and impact>`

## Affected Versions / Scope
- Repo / component: `<repo>` / `<module or endpoint>`
- Affected commit / versions: `<range or commit>`
- Fixed version: `<unpatched | version>`

## Root Cause
`<concise code-level explanation citing file, symbol, and missing guard>`

## Minimal Verification Steps
```bash
<exact minimized verification command>
```

Sanitized observed output:
```text
<exit code and scrubbed output>
```

## Severity & Preconditions
- **Severity:** `<info | low | medium | high | critical>`
- **Confidence / Status:** `<lead | verified>`
- **Preconditions:** `<auth level, config, user interaction, or network position>`

## Suggested Fix / Mitigation
```diff
--- a/<file>
+++ b/<file>
@@ -<line>,3 +<line>,4 @@
+<recommended guard or fix>
 <existing line>
```

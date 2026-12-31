# Variant Audit Report Template

Use this compact format when reporting verified or high-signal unpatched sibling findings.

## Finding: `<VAR-0001>` — `<Short Title>`

- **Status**: `lead` | `verified` (upgrade to `verified` only after confirming the full call path)
- **Reference Fix**: `<commit-or-pr-id>` (`<patched_file>:<line>`)
- **Sibling Location**: `<sibling_file>:<line_start>-<line_end>` (`<symbol>`)
- **Fingerprint**: `<file:symbol>`

### Original Fix vs Unpatched Sibling

| Aspect | Original Fix | Unpatched Sibling |
| --- | --- | --- |
| File & Symbol | `<patched_file>` / `<patched_symbol>` | `<sibling_file>` / `<sibling_symbol>` |
| Sink | `<sink_call>` | `<sink_call>` |
| Guard Present | `<guard_call>` | Missing in local function and checked callers |
| Caller Context | `<route / job / entrypoint>` | `<route / job / entrypoint>` |

### Call-Path Verification Notes

- Entry points checked: `<routes, CLI flags, workers>`
- Middleware / decorators / wrappers checked: `<none found | list>`
- Remaining assumption (if `status: "lead"`): `<exact manual check needed>`

### Suggested Remediation Diff

```diff
--- a/<sibling_file>
+++ b/<sibling_file>
@@ -<line>,3 +<line>,4 @@
+<guard_call>
 <sink_call>
```

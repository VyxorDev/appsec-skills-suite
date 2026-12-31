# GitHub Issue Template (Public Non-Security Bug)

Load this template **only** for public, non-security bugs. Confirm `scrub.py --check` exits `0` before posting.

## Title
`<area>: <short symptom under specific condition>`

## Minimal Reproducer
```bash
<exact minimized command>
```

Minimal input (if applicable):
```text
<smallest deterministic input>
```

## Expected vs Actual
- **Expected:** `<clean behavior or documented error>`
- **Actual:** `<observed exit code and sanitized output>`

## Environment
- Repo / commit: `<repo>@<commit>`
- OS / runtime: `<os> / <runtime version>`

## Optional Regression Test
```python
# Minimal test case locking down the fix
```

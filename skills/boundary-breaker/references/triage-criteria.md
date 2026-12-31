# Boundary Triage Criteria

Use this matrix to separate real parser/CLI defects from expected input rejection.

| Signal | Classification | Action |
| --- | --- | --- |
| Process exceeds `--timeout` | **Hang** | Keep as `lead` (`medium`); check loops, blocking reads, or regex backtracking |
| Negative exit code (signal crash) | **Crash** | Keep as `lead` (`medium`); verify root cause and memory/runtime safety |
| Unhandled traceback, panic, or segfault text in output | **Crash** | Keep as `lead` (`medium`); add clean error handling and regression test |
| Baseline exits `0`, variant exits differently or prints different normalized stdout | **Silent Differential** | Keep as `lead` (`low`); verify whether BOM, CRLF, or path-separator handling dropped data silently |
| Non-zero exit with clean user-facing error message and no traceback | **Expected Clean Error** | **PASS — do not report as a bug**; add fingerprint to `known-findings.json` only if you want it muted in future diffs |
| Exit `0` with identical normalized output to baseline | **Clean Handling** | **PASS** |

## Upgrading from `lead` to `verified`

- Re-run the exact `repro_command` from the emitted finding record.
- Confirm the behavior occurs on a production code path (not a test-only helper).
- Document the root cause and a minimal fix (e.g., `encoding="utf-8-sig"`, `errors="replace"` or explicit error catch, `PurePosixPath` / separator normalization).
- Never mark a finding `verified` without reproduced command output.

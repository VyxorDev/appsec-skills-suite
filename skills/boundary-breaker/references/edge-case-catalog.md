# Edge-Case Catalog

Compact reference for the deterministic cases emitted by `scripts/boundary_harness.py generate-corpus`.

## Encoding & Text (`text` profile -> `files/`)

| Case ID | Input | What It Catches |
| --- | --- | --- |
| `utf8_clean` | `key=value\n` | Clean baseline for differential comparison |
| `utf8_bom` | `\xef\xbb\xbfkey=value\n` | Readers using `utf-8` instead of `utf-8-sig`, silently corrupting the first key/header |
| `crlf_mixed` | `key=value\r\nsecond=ok\n` | Naive `.split("\n")` leaving stray `\r` characters |
| `empty` | 0 bytes | Index errors, empty-input panics, or missing validation |
| `long_line` | `key=` + 64 KiB `A` + `\n` | Fixed-buffer truncation, slow regex backtracking, or memory spikes |
| `null_byte` | `key=val\x00ue\n` | C-string truncation or unhandled `ValueError` in path/text sinks |

## Binary (`binary` profile -> `files/`)

| Case ID | Input | What It Catches |
| --- | --- | --- |
| `invalid_utf8` | Overlong/surrogate/`0xFF` bytes | Unhandled `UnicodeDecodeError` crashes instead of clean validation errors |
| `truncated_header` | 3-byte truncated PNG magic | Short-read panics or unchecked slice/struct unpack errors |
| `zero_bytes` | 64 zero bytes | Header parsers assuming non-zero framing or lengths |

## Path Normalization (`path` profile -> `path_cases.json`)

Emitted strictly as JSON strings (never created as filenames on disk) for cross-platform NTFS/POSIX safety:

| Case ID | String Value | What It Catches |
| --- | --- | --- |
| `posix_baseline` | `dir/sub/file.txt` | Clean baseline for separator normalization |
| `backslash_sep` | `dir\sub\file.txt` | Naive `.split("/")` treating Windows separators as a single component |
| `mixed_separators` | `dir/sub\file.txt` | Partial normalization failing on mixed `\` and `/` |
| `trailing_dot` | `dir/sub/file.txt.` | Windows stripping trailing dots during allowlist or extension checks |
| `trailing_space` | `dir/sub/file.txt ` | Inconsistent trimming before policy checks vs filesystem open |
| `extended_win_prefix` | `\\?\C:\temp\item.txt` | Checks bypassing prefix stripping on Windows extended-length paths |
| `dotdot_segment` | `dir/sub/../file.txt` | Lexical checks without canonical path resolution |
| `reserved_win_name` | `CON.txt` | Unhandled reserved device names on Windows targets |

## Optional Custom Extensions

When testing domain-specific parsers manually, add cases covering numeric extremes (`0`, `-1`, `2^31`, `2^63-1`, `NaN`/`Inf`), deeply nested JSON/XML, and duplicate keys.

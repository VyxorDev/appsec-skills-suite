# Variant Bug Patterns

High-signal incomplete-fix classes to check whenever a patch secures one code path in a codebase.

## Common Incomplete-Fix Classes

| Class | Typical Patch Guard | Where Siblings Hide |
| --- | --- | --- |
| Missing auth or role check | `require_role`, `check_permission`, auth decorator | Parallel format/version routes (`v1` vs `v2`, REST vs GraphQL, bulk/export endpoints) |
| Missing path normalization / containment | `resolve()` + base-dir check, `validate_safe_path`, allowlist | Secondary exporters/downloaders (`export_json`, `export_xml`, archive/temp readers) |
| Missing encoding / BOM / bounds check | length cap, strict UTF-8 decoding, canonicalization before check | Alternate parsers (batch importers, CLI tools, webhook/stream decoders) |
| Missing state or ownership check | tenant/owner ID filter, CSRF check, nonce/TTL validation | Update/delete/batch variants, background job consumers, retry handlers |
| Missing output/query parameterization | bound params, escaping helper, safe loader flag | Search/sort/filter helpers, legacy report builders, dynamic template renders |

## Spotting Wrapper & Middleware False Positives

Before keeping a candidate returned by `scan-siblings`, check whether the guard already runs elsewhere:

1. **Caller-side guard**: the matched function is private and every caller validates inputs before calling it.
2. **Router / middleware / decorator guard**: auth, CSRF, or tenant checks are applied at route-registration time or via class-level middleware.
3. **Helper name drift**: the sibling uses an equivalent guard under a different name (e.g. `assert_within_root` instead of `validate_safe_path`).
4. **Dead or unreachable path**: the sibling is never wired into routes, CLI commands, or background workers.
5. **Hardcoded input**: the sink argument is a constant or enum, not caller-controlled data.

If any of these apply and you confirm it in code, drop the candidate (or record its fingerprint in `known-findings.json` if it is a known false positive).

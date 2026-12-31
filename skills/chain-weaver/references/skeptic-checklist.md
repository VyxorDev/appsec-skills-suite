# Skeptic Checklist

Treat every graph-discovered chain as **guilty of being a false positive until proven**. Walk each hop `A -> B` and answer every question below.

## Per-Hop Disproof Questions

1. **Cookie & Browser Controls**
   - Does `SameSite=Lax` or `Strict` block the cross-site request?
   - Does `HttpOnly` prevent script from reading the token?
   - Are CORS `Access-Control-Allow-Origin` and `Allow-Credentials` actually set for an attacker-controlled origin?
2. **Auth & Session Gates**
   - Does hop `B` enforce an extra auth check, CSRF token, MFA prompt, or RBAC role not provided by hop `A`?
   - Is the endpoint bound to localhost/mTLS or gated by an API gateway policy that blocks the relay?
3. **Data & Format Mismatch**
   - Does `A`'s output match the exact format, encoding, TTL, and scope that `B` accepts (e.g. opaque UUID vs signed JWT, read-only token vs write scope)?
   - Does `A` return the value for the target principal or only the attacker's own session?
4. **Network & Protocol Reachability**
   - Can the SSRF primitive control the HTTP method, headers, and body that `B` requires (e.g. `POST` JSON vs `GET`-only)?
   - Do egress rules, DNS pinning, or allowlists block the target host/port?
5. **User Interaction & Preconditions**
   - Does the chain require unrealistic victim behavior (pasting tokens, disabling warnings, clicking multiple obscure prompts)?
   - Are there rate limits, lockouts, or short expiration windows that break reliability?
6. **Evidence Check**
   - Is every hop backed by code reference or runtime output, or is an edge assumed from naming/comments alone?

## Decision Rules

| Outcome | When to apply | Required action |
| --- | --- | --- |
| **DROP** | Any hop is blocked by a verified control, format mismatch, or unreachable boundary | Remove the chain from emitted findings and note the blocking control |
| **DOWNGRADE** | All hops look plausible, but one or more rely on unverified assumptions, rare preconditions, or heavy user interaction | Keep `status: "lead"`, lower `confidence` (usually `low`), cap severity if interaction is high, and list the exact assumption to verify |
| **KEEP AS LEAD** | Every hop fits logically from code review, no runtime repro yet | Keep `status: "lead"`, document exact code path per hop |
| **VERIFIED** | Every single hop has concrete runtime or code proof with no unproven links | Only then may `status` be upgraded to `"verified"` (never automatically by `chain_graph.py`) |

## Common False-Chain Patterns

- Treating a `leak_internal_id` UUID as sufficient for `auth_bypass` when an ACL still checks ownership.
- Chaining `open_redirect` into token theft without confirming a token is actually placed in the redirect URL or `Referer`.
- Linking `GET`-only SSRF to a `POST`-only internal admin endpoint requiring custom headers.
- Claiming `xss` -> `account_takeover` when sensitive actions require password re-auth or passkey confirmation.

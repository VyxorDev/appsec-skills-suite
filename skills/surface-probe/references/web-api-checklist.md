# Passive Web & API Triage Checklist

Use when reviewing findings emitted by `scripts/probe_surface.py`.

## HTTP Headers
- **CSP**: missing CSP is `low` on JSON-only APIs; higher priority on HTML apps rendering user content.
- **HSTS**: only applies to HTTPS endpoints serving browser clients.
- **X-Content-Type-Options: nosniff**: prevents MIME sniffing on uploaded/dynamic responses.
- **X-Frame-Options / `frame-ancestors`**: required for HTML pages handling authenticated actions.
- **Referrer-Policy**: recommended (`strict-origin-when-cross-origin` or `no-referrer`) to limit URL/token leaks.

## Cookies
- Session cookies should set `HttpOnly`, `Secure` (HTTPS), and `SameSite=Lax` or `Strict`.
- Non-sensitive UI preference cookies lacking `HttpOnly` may be downgraded to `info` or `FALSE_POSITIVE`.

## CORS
- `Access-Control-Allow-Origin` reflecting an arbitrary origin (`https://probe.invalid`) alongside `Access-Control-Allow-Credentials: true` is a high-signal misconfiguration.
- Public read-only unauthenticated endpoints returning `*` *without* `Allow-Credentials: true` are normally expected.

## OpenAPI / Swagger
- Verify whether an unauthenticated `POST`/`PUT`/`PATCH`/`DELETE` route is intentionally public (e.g. login/signup) or missing auth middleware.
- Credentials, API keys, and tokens belong in `Authorization` headers, never `in: query`.

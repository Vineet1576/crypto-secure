# Error Leakage & Timing Safety (v3.1.0)

## Implemented in code

- **Uniform external error messages** by default (`safeErrorMessages: true`).
  - Auth/parse/decrypt failures return generic messages (e.g. "request rejected", "session rejected").
  - Stable error codes are still returned in JSON/`x-cs-error` for client handling.
- **No payload/key logging in middleware**. Audit events include metadata/reason codes only.
- **Structured audit reasons** (internal): `header_limit`, `route_quota`, `sid_route_quota`, `revoked`, `stale_kid`, etc.
- **Constant-time comparison utility** used for sensitive comparisons (e.g., HMAC verification path).

## Existing audit docs

- [Constant-Time Audit](constant-time-audit.md)
- [Constant-Time Audit Pass](constant-time-audit-pass.md)

## Guidance

- Keep `safeErrorMessages` enabled in production.
- Do not log decrypted payloads, keys, or raw tokens.
- Use generic client-facing messages; keep detailed reasons in internal audit systems.
- Terminate TLS at trusted edge and use WAF/rate-limits to reduce probing signal.

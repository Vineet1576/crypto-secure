# Migration / Deprecation Notes (v2 -> v3)

## Breaking changes
- v3 wire format is **not** compatible with v2 (`v:3` envelope with `eky/ekx/meta.sid/meta.cn`).
- `requireSession` + replay store are the secure default path; strict profile enables safer defaults.
- Key distribution uses `/crypto-secure/keys` (KEM keyset) and `/crypto-secure/session` (session open).

## v2 to v3 checklist
1. Upgrade server to `crypto-secure@3` and configure a `KeyProvider` (`LocalKeyProvider` for dev only).
2. Use `SecureClient` (browser/node) or v3 envelope APIs; do not mix v2 clients with v3 server endpoints.
3. Enable strict mode: `createStrictMiddlewareOptions({ provider, requestCtx: ({method,path}) => `${method} ${path}` })` and set client `requestCtx` to match.
4. Use `RedisReplayStore` in multi-pod deployments.
5. Persist TOFU pin with `pinStore` in clients.
6. Put WAF/rate limits in front; use `createEdgeShield()` as app-layer companion.

## Deprecations
- v2 crypto format/endpoints are deprecated; keep v2 only for legacy clients on isolated routes.
- Plaintext passthrough should be disabled (`requireSession: true`) for protected APIs.

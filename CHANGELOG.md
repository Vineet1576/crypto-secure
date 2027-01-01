# CHANGELOG

## 3.1.0 (2026-12-31)
- Phase 0-3 hardening: strict preset, audit/metrics hooks, request-context AAD binding, version/counter/body guards, key commitment option, atomic Redis replay Lua path, TOFU pin persistence, revoke/refresh/max-use/quotas, handshake nonce (strict default), streaming guards + framed sequence/authenticated-end helpers.
- Phase 4 (local-scope): LocalKeyProvider rotation grace + kill-switch + rotation metadata; tenant-namespaced replay store; encrypted-at-rest local dev keystore helper.
- Phase 5/6/7: OTel-ready metrics sink/adapter, schema validation hook, Edge Shield + WAF docs, fuzz/e2e workflows/tests, SBOM/provenance release workflow, migration/constant-time audit docs.

## 3.0.0
- v3 rewrite: TypeScript, ESM-first, Node/Browser exports.
- Crypto: hybrid ML-KEM-1024 + X25519, HKDF-SHA-384 combiner, AES-256-GCM.
- Mandatory replay metadata (`sid`,`cn`) bound in AAD; strict replay store + Redis store.
- Signed keyset endpoint (Ed25519) + client TOFU pinning/pinStore and verified rotation.
- Strict security profile, request-context AAD binding, version/downgrade guards, counter/body limits.
- Session revoke endpoint, max-use guard, schema validation hook.
- Edge Shield app-layer probe blocking + rate limit guidance.
- Streaming chunk guards (size/index/header validation).
- CI tests + audit + CodeQL workflows.

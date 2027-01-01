# Session Hardening (v3.1.0)

## Implemented in code

- **Signed session tokens** (HMAC/Ed25519 provider-backed signing via KeyProvider).
- **Short TTL sessions** (`sessionTtlSec`, default 3600).
- **Handshake nonce required in strict mode** (one-time nonce issued by `/crypto-secure/keys`, consumed on session open).
- **Session refresh**: `POST /crypto-secure/session/refresh`.
- **Session revoke**: `POST /crypto-secure/session/revoke` (also in-memory revocation tracking).
- **Optional revocation store**: `revocationStore` for shared/distributed revocation.
- **Max-use guards**: `sessionMaxUses` / `maxMessagesPerSession`.
- **Counter limits**: `maxCounter`.
- **Per-session quotas**: `perSidRateLimit`.
- **Client key fingerprint binding**: session token includes `ckf` (client keyset fingerprint) and middleware verifies it against the registered session keyset.
- **Token metadata checks**: token fields validated; `iat`/exp sanity checks; `jti` issued.

## Endpoints

- `GET /crypto-secure/keys` — keyset + signing metadata + handshake nonce
- `POST /crypto-secure/session` — open session (requires client keyset; nonce in strict mode)
- `POST /crypto-secure/session/refresh` — refresh token/expiry
- `POST /crypto-secure/session/revoke` — revoke session

## Recommended settings

```ts
createExpressMiddleware({
  provider,
  securityProfile: "strict",
  requireSession: true,
  requireHandshakeNonce: true,
  sessionTtlSec: 3600,
  sessionMaxUses: 100000,
  perSidRateLimit: { windowMs: 60_000, max: 120 },
});
```

## Notes

- mTLS/channel binding can be added at infrastructure/gateway layer; crypto-secure validates app-layer session/token binding.
- For multi-pod deployments, use shared replay/revocation stores.

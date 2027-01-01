# DoS / Resource Exhaustion (v3.1.0)

This document covers app-layer protections in crypto-secure. **Edge/WAF/CDN controls are still required** for volumetric and slow-body attacks.

## Implemented in code

- **Body size guard**: `maxBodyBytes` (default 2,000,000 bytes in strict preset).
- **Header size guard**: `maxHeaderBytes` (default 16,384 bytes) -> rejects with `431 E_LIMIT`.
- **Envelope field pre-parse caps**: `maxEnvelopeFieldBytes` (default 2,500,000 chars) for `kid/eky/ekx/iv/ct/t/km` and meta sid size checks.
- **Counter/message limits**: `maxCounter`, `maxMessagesPerSession`, `sessionMaxUses`.
- **Per-session route quota**: `perSidRateLimit`.
- **Per-route quota**: `perRouteRateLimit` (enforced in middleware).
- **Custom rate-limit hook**: `rateLimit(ctx)` (return `false` to reject with 429).
- **In-memory limiter pruning**: `createInMemoryRateLimiter({ windowMs, max, maxKeys })` prunes expired keys to avoid memory growth.
- **Session registry cap/eviction**: `maxSessions` (default 200,000), expired-first eviction then oldest eviction.
- **Uniform safe errors**: `safeErrorMessages` (default true) avoids leaking parse/auth details.

## Recommended setup

```ts
import { createExpressMiddleware, createInMemoryRateLimiter, createStrictMiddlewareOptions } from "crypto-secure/server";

app.use(createExpressMiddleware(createStrictMiddlewareOptions({
  provider,
  rateLimit: createInMemoryRateLimiter({ windowMs: 60_000, max: 100 }),
  perSidRateLimit: { windowMs: 60_000, max: 120 },
  perRouteRateLimit: { windowMs: 60_000, max: 1000 },
  maxBodyBytes: 2_000_000,
  maxHeaderBytes: 16_384,
})).middleware);
```

## Operational notes (still required)

- Use WAF/CDN rate limits and bot protection.
- Set reverse-proxy request size/timeouts (Nginx/Caddy/Cloudflare).
- Use TLS and keep app behind proxy.
- Monitor `E_RATE_LIMIT` / `E_LIMIT` audit events.

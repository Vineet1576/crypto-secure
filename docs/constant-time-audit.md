# Constant-Time / Crypto Audit Pass (v3) — Checklist

Status: code-level checklist (not a third-party audit). Use for release gating.

## Secrets / comparisons
- [x] Session token signature verification uses constant-time compare (`constantTimeEqual`) in `src/core/session.ts`.
- [x] Key commitment comparison uses constant-time compare (`constantTimeEqual`) in `src/core/envelope.ts`.
- [x] HMAC verification uses constant-time compare in provider (`LocalKeyProvider.verify`).

## Key/secret handling
- [x] `Secret` wrapper zeroizes on dispose (`src/core/memory.ts`).
- [x] AAD/key buffers zeroized in decrypt/encrypt paths where practical.
- [x] LocalKeyProvider refuses production use (`NODE_ENV=production` guard).

## Validation / fail-closed
- [x] Envelope structure/field-size validation before expensive work (`parseV3Envelope`).
- [x] Version/downgrade checks (v3 only; strict `x-cs-version`).
- [x] Replay/counter monotonicity enforced before decrypt acceptance.
- [x] Request body size / counter / max-use guards.

## Error oracle hardening
- [x] External middleware errors use uniform JSON shape `{ error, message }`.
- [x] Session reject message is generic (`session rejected`).
- [ ] Formal side-channel lab measurement (timing) not performed in this repo.

## Non-goals / external controls
- Transport TLS, WAF/rate limiting, host hardening, and secret scanning response are deployment responsibilities (see `docs/security-hardening.md`).

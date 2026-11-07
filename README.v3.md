# crypto-secure v3 (Post-Quantum + Production Hardening)

v3 upgrades the v2 hybrid (ECDH P-256 + AES-256-GCM) stack with:

- **Hybrid PQC KEM** — ML-KEM-1024 ⊕ X25519, HKDF-SHA-384 combiner bound to `kid/epoch`
- **Mandatory replay protection** — per-session signed token + strictly-monotonic `cn`, both bound as GCM AAD
- **CRIME/BREACH mitigation** — gzip is policy-gated (≥25% saving, no secret-named fields) + 0–200 B random length masking
- **Memory hygiene** — `Secret` + `secureZero` across every key path
- **Providers** — Local (dev-only, hard-fails in production), **HashiCorp Vault Community** (free, Transit+KV), **GCP KMS Autokey** (always-free tier)
- **Adapters** — Express, Fastify, Koa, Next.js Route Handler, NestJS guard
- **Streaming** — 256 KiB chunked AEAD (Node `pipelined` pumps) for O(chunk) memory

## Quick start (Express)

```ts
import express from "express";
import { VaultTransitProvider, createExpressMiddleware } from "crypto-secure/v3/server";

const provider = new VaultTransitProvider({
  address: "http://localhost:8200",
  token: process.env.VAULT_TOKEN!,
});
const cs = createExpressMiddleware({ provider });
const app = express();
app.use(express.json({ limit: "16mb" }));
app.use(cs.middleware);
app.post("/greet", (req, res) => res.json({ hello: "v3", echo: req.body }));
app.listen(3000);
```

```ts
// Browser
import { SecureClient } from "crypto-secure/v3/browser";

const client = new SecureClient({ fetchFn: fetch });
await client.openSession(); // fetches keys + stats session (or auto on sendSecure)
const out = await client.sendSecure("/greet", { msg: "hi v3" });
```

## KMS notes

| Provider | Cost | Session signing | KEM secret at rest |
|---|---|---|---|
| HashiCorp Vault Community | **Free forever** (self-host) | Transit `sign` (`cs3-session`) | Transit `encrypt` (`cs3-kem`) → KV v2 `secret/crypto-secure/kem/<kid>` |
| GCP KMS Autokey | **Always-free** (100 key versions + 10k ops/mo) | RSA-2048 `:sign` | AES-256 `:encrypt` → blob store |
| Local (dev) | Free | HMAC-SHA-256 | In-memory |

For >~14 ops/hr traffic prefer Vault (no op ceiling). GCP Autokey is ideal for dev/onboarding.

## Vault policies

```
path "transit/keys/cs3-session"         capabilities = ["read","update"]
path "transit/keys/cs3-kem"              capabilities = ["read","update"]
path "transit/sign/cs3-session"          capabilities = ["update"]
path "transit/encrypt/cs3-kem"           capabilities = ["update"]
path "transit/decrypt/cs3-kem"           capabilities = ["update"]
path "secret/data/crypto-secure/*"       capabilities = ["create","read","update"]
```

Run locally: `docker run -d --name vault -p 8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=s.test hashicorp/vault server -dev`

## Stateless scaling

- Session auth is **stateless** (server-signed token verified per request via KMS/Vault).
- Replay counters: `MemoryReplayStore` (per-pod, lenient) or `RedisReplayStore` (strict, shared).
- KDF context is fully static (`crypto-secure-v3/*` salts) — no local-only state.

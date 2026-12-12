# crypto-secure

**Post-quantum hybrid encryption library (ML-KEM-1024 ⊕ X25519 + AES-256-GCM) with Express middleware and browser client for automatic end-to-end encrypted communication.**

Drop it into your Express backend + React/Vue/any frontend and get **end-to-end encryption with 4 lines of code** — no crypto expertise required.

---

## Why crypto-secure? (The Problem It Solves)

In today's era of mass surveillance, data breaches, and API sniffing, **HTTPS alone is not enough**:

| Threat | HTTPS Protection | crypto-secure Protection |
|---|---|---|
| TLS termination at load balancer | ❌ — plaintext inside your network | ✅ — end-to-end encrypted |
| Cloud provider / hosting access | ❌ — can read your data | ✅ — only your keys can decrypt |
| Man-in-the-middle at proxy layer | ❌ — TLS is terminated | ✅ — Hybrid PQC + AES-GCM envelope |
| Database leak (server-side) | ❌ — logged after decryption | ✅ — never stored in plaintext |
| Insider access to server memory | ❌ — plaintext in process | ✅ — encrypted until handled |
| Store-now-decrypt-later (quantum) | ❌ — ECDH/RSA breakable by Shor | ✅ — ML-KEM-1024 resists quantum |
| Replay / reordering attacks | ❌ — captured payload can be resent | ✅ — monotonic `cn` bound in AAD + signed session |

**What makes it unique:** Unlike libraries that just provide raw crypto functions, `crypto-secure` gives you **drop-in middleware** that makes every request and response automatically encrypted — your route handlers don't change at all.

---

## Features

- **🔐 Hybrid post-quantum KEM** — ML-KEM-1024 (FIPS 203) ⊕ X25519 with an HKDF-SHA-384 dual-PRF combiner bound to `kid`/`epoch`. The session key is strong if *either* layer holds — defeats store-now-decrypt-later.
- **✅ Authenticated encryption (AEAD)** — AES-256-GCM prevents tampering, padding oracle attacks, and chosen-ciphertext attacks (unlike AES-CBC).
- **🔢 Mandatory replay protection** — Every envelope carries `sid` + strictly-monotonic `cn` inside the GCM AAD. The server rejects duplicates and rewinds (`E_REPLAY`) before doing any heavy crypto. No optional-AAD foot-gun.
- **📦 Policy-gated compression** — Plaintext is gzip-compressed *only* when it saves ≥25% and carries no secret-named fields (or high-entropy data). A random 0–200 B padding block always masks the ciphertext length (CRIME/BREACH mitigation).
- **🔄 Express middleware** — `createExpressMiddleware({ provider })` auto-decrypts incoming `req.body` and auto-encrypts outgoing `res.json()`. Zero changes to your route handlers. Built-in `GET /crypto-secure/keys` and `POST /crypto-secure/session` endpoints.
- **🌐 Browser client** — Full Web Crypto + `@noble` implementation. Works with React, Vue, Angular, vanilla JS. No `node:crypto` in the bundle.
- **🪝 Automated key & session manager** — `SecureClient` fetches + validates the server keyset, opens a session, owns both monotonic counters, and transparently re-handshakes on `E_STALE_KID` / `E_BAD_SESSION`. No manual Axios `setServerPublicKey()`.
- **🔑 Fresh keys per message** — Every envelope gets a fresh ML-KEM encapsulation and X25519 ephemeral keypair. Perfect forward secrecy at the message level.
- **🧹 Memory hygiene** — `Secret` container + `secureZero()` wipe every derived key, shared secret, and intermediate buffer.
- **💾 Externalized private keys** — `LocalKeyProvider` (dev-only, hard-fails in `NODE_ENV=production`) plus `VaultTransitProvider` (HashiCorp Vault Community — **free forever**) and `GcpKmsAutokeyProvider` (always-free tier). No `./keys/*.pem` on disk in production.
- **🌊 Streaming** — 256 KiB chunked AEAD + Node stream pumps. O(chunk) memory for multi-GB payloads.
- **🧩 Framework adapters** — One transport-agnostic core (`createMiddlewareCore`) drives Express, Fastify, Koa, Next.js Route Handlers, and NestJS guards. Same security logic everywhere.
- **🛡️ Decompression bomb protection** — Gunzip decompression limited to 10 MB by default (configurable). Plaintext size-capped before base64 decode.

---

## Comparison: Traditional vs crypto-secure

| Aspect | Traditional Approach | crypto-secure |
|---|---|---|
| **Setup time** | Days (select algos, implement KEM, sessions, middleware) | **Minutes** |
| **Lines of code** | 30–100+ per project | **4 lines** (backend) / **6 lines** (frontend) |
| **Encryption type** | Manual per-endpoint | **Automatic** via middleware |
| **Algorithm** | AES-CBC (vulnerable) or raw RSA (slow) | **ML-KEM-1024 ⊕ X25519 + AES-256-GCM** |
| **Key exchange** | Hardcoded keys or complex PKI | Hybrid PQC KEM with keyset `kid`/rotation |
| **Forward secrecy** | ❌ Rarely implemented | ✅ Per-message (ephemeral X25519 + fresh KEM) |
| **Replay protection** | ❌ None | ✅ Monotonic counter bound in AAD |
| **Quantum resistance** | ❌ ECDH/RSA breakable by Shor | ✅ ML-KEM-1024 (FIPS 203) |
| **Tamper detection** | None (CBC) | Built-in (GCM authentication tag) |
| **Wire size** | Full plaintext + padding | Policy-gated compression + random length masking |
| **Frontend support** | Usually none provided | WebCrypto browser bundle (React, Vue, etc.) |
| **Key storage** | Manual file management | KMS-backed (Vault/GCP) or dev-only memory |

---

## How It Works (Protocol)

### Wire Format (v3 — hybrid PQC)

Every encrypted payload on the wire uses this JSON envelope:

```json
{
  "v": 3,
  "kid": "<server keyset id>",
  "eky": "<base64url ML-KEM-1024 ciphertext>",
  "ekx": "<base64url X25519 ephemeral public key>",
  "iv":  "<base64url 12-byte IV>",
  "ct":  "<base64url AES-GCM ciphertext>",
  "t":   "<base64url 16-byte GCM tag>",
  "cd":  "identity" | "gzip",
  "pl":  42,
  "meta": { "sid": "<session id>", "cn": 1234 }
}
```

#### Line-by-line

| Field | What it is | Why it's there / notes |
|---|---|---|
| `v: 3` | **Version discriminator** | Only major version 3 is accepted. The reader never has to guess the format — v2/RSA envelopes can't be confused with v3. |
| `kid` | **Keyset ID** of the server KEM keys | The server looks the secret up by `kid`. A mismatch returns `E_STALE_KID` (client refetches `/crypto-secure/keys` and retries). Also bound into the HKDF info string. |
| `eky` | **ML-KEM-1024 ciphertext** (1568 B → ~2088 base64url chars) | Post-quantum encapsulation output. One of the two inputs to the hybrid combiner — this is what blocks **store-now-decrypt-later** attacks. |
| `ekx` | **X25519 ephemeral public key** (32 B → 43 chars) | Classical-layer ephemeral public key, fresh per envelope. The ephemeral *private* key is discarded after encryption → per-message forward secrecy. The second combiner input. |
| `iv` | **AES-GCM nonce** (12 B → 16 chars) | Random per envelope. Never reused with the same envelope key (the KEM root is unique per envelope, so this is structurally safe). Wiped after use. |
| `ct` | **AES-GCM ciphertext** (variable length) | The encrypted payload: JSON → (gzip or identity) → + random padding → AES-256-GCM. This is the *only* field that holds the encrypted data. Key = `HKDF-SHA-384(MLShared‖XShared)` → `HKDF(envelope-enc/v1, "aes-256-gcm/enc")`. |
| `t` | **Authenticated tag** (16 B → 24 chars) | GCM tag covering both `ct` **and** `meta` (via AAD). Any tamper → `E_AUTH`. |
| `cd` | **Compression descriptor** | `"identity"` = raw JSON bytes were encrypted, `"gzip"` = gzipped first. The decryptor knows exactly which codec to undo. Gzip is only used when it saves ≥25% and the payload has no secret-named keys / high-entropy data. |
| `pl` | **Padding length** (0–200 bytes) | Random trailing padding appended after compression. Masks the real ciphertext length so a network observer can't infer plaintext structure (CRIME/BREACH mitigation). The decryptor strips exactly `pl` bytes. |
| `meta.sid` | **Session ID** (from `POST /crypto-secure/session`) | Ties every envelope to a server-signed session token, verified per request. Part of the AAD — tampering with it breaks the tag. |
| `meta.cn` | **Monotonic counter** (starts at 1) | The server runs `checkAndAdvance(sid, cn)` *before* decrypting. Duplicates or rewinds → `E_REPLAY`. Also part of the AAD — you can't just rewrite it on the wire. |

Key derivation, fully spelled out:

```text
OKM = HKDF-SHA-384(
        ML-KEM-1024 sharedSecret ‖ X25519 sharedSecret ,
        salt  = "crypto-secure-v3/kem-combiner/v1",
        info  = kid/epoch
      )  → 32 bytes

envelopeKey = HKDF-SHA-384(OKM,
                salt = "crypto-secure-v3/envelope-enc/v1",
                info = "aes-256-gcm/enc")

ct = AES-256-GCM-Encrypt(envelopeKey, iv, paddedPlaintext,
      aad = "CS3-a‖ kid‖ sid‖ cn‖ ctx")
```

The envelope key is **never stored or sent** — it exists only for the integer lifetime of `encryptV3Envelope`/`decryptV3Envelope` and is wiped via `secureZero`. The *long-term* secret (the server's KEM keypair) lives in Vault Transit (wrapped `cs3-kem` → KV `secret/crypto-secure/kem/<kid>`), GCP KMS (`:encrypt` wrap → blob store), or in-process memory for `LocalKeyProvider` (dev only).

The server keyset (fetched from `GET /crypto-secure/keys`) looks like:

```json
{
  "v": 3,
  "kid": "…",
  "epoch": 1,
  "createdAt": 1720000000000,
  "expiresAt": 1720086400000,
  "mlkem": "<base64url ML-KEM-1024 pk>",
  "x25519": "<base64url X25519 pk>"
}
```

### Encryption Flow (v3)

```mermaid
flowchart TB
    P[Plaintext JSON] --> J[JSON.stringify]
    J --> POLICY{Compression policy}
    POLICY -- "≥1 KB, saves ≥25%,<br/>no secret keys" --> GZ[gzip]
    POLICY -- "small / secret / high-entropy" --> ID[identity]
    GZ --> PAD[+ 0–200 B random padding<br/>length masking]
    ID --> PAD
    PAD --> AEAD[AES-256-GCM encrypt]
    KEM1[Ephemeral X25519<br/>xShared] --> HKDF
    KEM2[ML-KEM-1024 encap<br/>eky + mlShared] --> HKDF
    HKDF[HKDF-SHA-384<br/>salt: kem-combiner/v1<br/>info: kid/epoch] --> AEAD
    AEAD --> AAD[AAD = kid ‖ sid ‖ cn<br/>‖ epoch ‖ route-hash]
    AAD --> OUT[[JSON envelope<br/>v, kid, eky, ekx, iv, ct, t, meta]]
    OUT -.->|secureZero| WIPE[(wipe keys)]
    classDef input fill:#e3f2fd,stroke:#1976d2,color:#0d47a1
    classDef policy fill:#fff3e0,stroke:#f57c00,color:#e65100
    classDef kem fill:#f3e5f5,stroke:#8e24aa,color:#4a148c
    classDef crypto fill:#e8f5e9,stroke:#43a047,color:#1b5e20
    class P,J,GZ,ID,PAD,OUT input
    class POLICY policy
    class KEM1,KEM2,HKDF kem
    class AEAD,AAD,WIPE crypto
```

### Decryption Flow (v3)

```mermaid
flowchart TB
    ENV[[JSON envelope]] --> PARSE[Parse + validate<br/>v, kid, sizes, meta]
    PARSE --> TOK{Session token<br/>server-signed?}
    TOK -- "invalid → E_BAD_SESSION" --> REJ1[Reject]
    TOK -- "valid" --> REPLAY{Replay gate<br/>checkAndAdvance sid/cn}
    REPLAY -- "duplicate / rewind → E_REPLAY" --> REJ2[Reject<br/>before heavy crypto]
    REPLAY -- "fresh" --> DEKMS[KMS decapsulate<br/>Vault/GCP unwrap]
    DEKMS --> OKM[Same HKDF OKM<br/>both layers must match]
    OKM --> OPEN[AES-256-GCM open<br/>verify tag over AAD+ct]
    OPEN -- "tamper → E_AUTH" --> REJ3[Reject]
    OPEN -- "valid" --> UNPAD[Strip padding<br/>gunzip, size-limited]
    UNPAD --> JSON[JSON.parse<br/>restore plaintext]
    REJ1 & REJ2 & REJ3 --> ERR[(E_* error)]
    classDef good fill:#e8f5e9,stroke:#43a047,color:#1b5e20
    classDef warn fill:#fff3e0,stroke:#f57c00,color:#e65100
    classDef bad fill:#ffebee,stroke:#d32f2f,color:#b71c1c
    classDef neutral fill:#e3f2fd,stroke:#1976d2,color:#0d47a1
    class ENV,PARSE,DEKMS,OKM,UNPAD,JSON neutral
    class TOK,REPLAY,OPEN warn
    class REJ1,REJ2,REJ3,ERR bad
```

### Key Exchange & Session Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as SecureClient<br/>(Browser / Node)
    participant S as Middleware<br/>(Express + KMS)
    participant K as KMS<br/>(Vault / GCP / Local)
    C->>S: GET /crypto-secure/keys
    S->>K: getKemKeyset()
    K-->>S: { v:3, kid, mlkem, x25519 }
    S-->>C: { v:3, kid, mlkem, x25519 }
    C->>S: POST /crypto-secure/session<br/>{ clientKeyset, serverKid }
    S->>S: validate clientKeyset
    S->>S: register sid + client keyset
    S->>K: sign(session payload)
    K-->>S: signature
    S-->>C: { sid, token, serverKeyset, exp }
    Note over C,S: Encrypted traffic (cn monotonic)
    C->>S: POST /api/data<br/>x-cs-session: token<br/>Body: v3 envelope
    S->>K: verify(token) per request
    S->>S: replay gate checkAndAdvance(sid, cn)
    S->>K: decapsulate(eky, ekx)
    K-->>S: shared secret OKM
    S->>S: AES-GCM open → req.body
    S-->>C: v3 envelope (client keyset)<br/>nextCn++ per reply
    C->>C: decrypt + verify response cn
```

Per-request crypto is O(1) handshake + O(length) AEAD. Counter/HKDF stay stateless across replicas — only the replay window is per-pod (memory) or shared (Redis).

---

## Architecture

```mermaid
flowchart TB
    subgraph PROTO[Shared Protocol v3]
        P1[Hybrid PQC KEM<br/>ML-KEM-1024 ⊕ X25519]
        P2[HKDF-SHA-384<br/>dual-PRF combiner]
        P3[AES-256-GCM<br/>authenticated]
        P4[Policy-gated gzip<br/>+ length masking]
        P5[Base64url wire<br/>sid/cn AAD binding]
    end
    subgraph SERVER[Node.js server]
        S1[src/core/<br/>hybrid KEM · AES-GCM<br/>compression · replay]
        S2[KeyProvider<br/>Vault / GCP KMS / Local]
        S3[src/middleware/<br/>core + express/fastify<br/>koa/next/nest]
        S4[Streaming pumps<br/>256 KiB chunks]
    end
    subgraph BROWSER[Browser client]
        B1[src/client/browser.ts<br/>WebCrypto AES-GCM]
        B2[CompressionStream<br/>async gzip]
        B3[SecureClient<br/>auto-rotate keys]
        B4["Noble KEM<br/>ML-KEM + X25519"]
    end
    PROTO --> SERVER
    PROTO --> BROWSER
    S3 --> S1
    S1 --> S2

    classDef proto fill:#f3e5f5,stroke:#8e24aa,color:#4a148c
    classDef server fill:#e3f2fd,stroke:#1976d2,color:#0d47a1
    classDef browser fill:#e8f5e9,stroke:#43a047,color:#1b5e20
    class P1,P2,P3,P4,P5 proto
    class S1,S2,S3,S4 server
    class B1,B2,B3,B4 browser
```

**Production topology (stateless scaling):**

```mermaid
flowchart TB
    subgraph CLIENT[Client Application · Browser/Mobile]
        C1[Web Crypto API<br/>+ Streams]
        C2[Automated Key Manager<br/>SecureClient]
    end
    subgraph GW[API Gateway / Edge Proxy]
        G1[Routing metadata<br/>Rate limits]
    end
    subgraph APP[Application Cluster · Stateless]
        A1[Multi-tenant Context<br/>Middleware]
        A2[External Key Storage<br/>Vault / GCP KMS]
    end
    CLIENT -->|Encrypted envelope<br/>+ public key handshake| GW
    CLIENT -->|Public key handshake| GW
    GW -->|Passthrough| APP
    APP -->|Encrypted responses| CLIENT
    A1 --> A2

    classDef client fill:#e8f5e9,stroke:#43a047,color:#1b5e20
    classDef gw fill:#fff3e0,stroke:#f57c00,color:#e65100
    classDef app fill:#e3f2fd,stroke:#1976d2,color:#0d47a1
    class C1,C2 client
    class G1 gw
    class A1,A2 app
```

KDF context strings are static (`crypto-secure-v3/*`) — any replica decrypts any tenant's stream without shared local state.

---

## Backend Usage (Express)

### Install

```bash
npm install crypto-secure
```

### Minimum Setup (Vault, recommended)

```ts
import express from "express";
import {
  VaultTransitProvider,
  createExpressMiddleware,
} from "crypto-secure/v3/server";

const provider = new VaultTransitProvider({
  address: "http://localhost:8200",
  token: process.env.VAULT_TOKEN!,
});

const app = express();
app.use(express.json({ limit: "16mb" }));
app.use(createExpressMiddleware({ provider }).middleware);

app.post("/greet", (req, res) => {
  console.log("session:", req.cs?.sid);
  res.json({ hello: "v3", echo: req.body });
});
```

### Dev Setup (Local provider)

```ts
import { LocalKeyProvider, createExpressMiddleware } from "crypto-secure/v3/server";
const provider = new LocalKeyProvider();
app.use(createExpressMiddleware({ provider }).middleware);
```

> Note: `LocalKeyProvider` **throws in `NODE_ENV=production`** - use Vault or GCP KMS for any deployment.

### Hardening options (rate limit + audit hook)

```ts
import { createExpressMiddleware, createInMemoryRateLimiter } from "crypto-secure/v3/server";

const limiter = createInMemoryRateLimiter({ windowMs: 60_000, max: 100 }); // per IP/method/path

app.use(createExpressMiddleware({
  provider,
  rateLimit: limiter, // return false => 429 E_RATE_LIMIT
  onAudit: (e) => console.log("[crypto-secure]", e), // { kind, code?, path, method, sid? }
}).middleware);
```

> The built-in limiter is single-process. For multi-pod deployments use a shared store (e.g. Redis) behind the same `rateLimit` hook. `onAudit` is a minimal telemetry hook you can forward to OpenTelemetry/logging.

---

## Frontend Usage (Browser / Node)

### Install

```bash
npm install crypto-secure
```

### Setup (autonomous — 3 lines)

```ts
import { SecureClient } from "crypto-secure/v3/browser";

const client = new SecureClient({ fetchFn: fetch });
const out = await client.sendSecure("/greet", { msg: "hi v3" });
```

`sendSecure` handles keyset fetch, session open, counter increment, and decryption transparently. For streaming:

```ts
const { encryptStreamPump, decryptStreamPump } = await import("crypto-secure/v3/server");
```

---

## API Reference

### Server-side (`crypto-secure/v3/server`)

| Function | Description |
|---|---|
| `createExpressMiddleware({ provider, ...options })` | Returns `{ middleware, revokeSession, registrySize }` |
| `createMiddlewareCore({ provider, ...options })` | Transport-agnostic middleware engine |
| `createFastifyPlugin({ provider })` | Fastify plugin factory |
| `createKoaMiddleware({ provider })` | Koa middleware factory |
| `createNextSecureHandler(handler, { provider })` | Next.js Route Handler wrapper |
| `createNestGuard({ provider })` | NestJS guard factory (decrypts + encrypts responses via `res.json` wrapper) |
| `createInMemoryRateLimiter({ windowMs, max })` | Fixed-window limiter helper; returns a `rateLimit` hook (single-process) |
| `encryptStreamPump({ source, sink, ... })` | Streaming encryption pump (Node streams) |
| `decryptStreamPump({ source, secret })` | Streaming decryption pump |

**Middleware options (core/Express):** `provider` (required), `decryptRequestBody`/`encryptResponseBody` (default `true`), `requireSession` (default `false`), `replayStore`, `routes` (`/crypto-secure/keys`, `/crypto-secure/session`), `sessionTtlSec`, `compressionMode`, `responseCtx`, `rateLimit(ctx) => boolean` (return `false` → `429 E_RATE_LIMIT`), `onAudit(event)` (telemetry hook: `{ kind, code?, path, method, sid? }`).

### Core (`crypto-secure`)

| Function | Description |
|---|---|
| `encryptV3Envelope(payload, { keyset, sid, cn, ctx? })` | Encrypts one envelope (hybrid KEM + AEAD) |
| `decryptV3Envelope(env, { secret, replayStore })` | Decrypts with replay check → plaintext |
| `decryptV3EnvelopeWithRoot(env, opts, deriveRoot)` | KMS-native decapsulation path |
| `generateKemKeyset()` | Generates a hybrid KEM keyset + secret |
| `makeSessionToken(…)` / `verifySessionToken(…)` | Session issue/verify |
| `Secret`, `secureZero()` | Memory hygiene |
| `MemoryReplayStore`, `RedisReplayStore`, `StatelessReplayStore` | Replay stores |
| `VaultTransitProvider`, `GcpKmsAutokeyProvider`, `LocalKeyProvider` | KMS backends |

### Browser-side (`crypto-secure/v3/browser`)

| Function | Description |
|---|---|
| `SecureClient` | Automated handshake + `sendSecure` + `encryptRequest`/`decryptResponse` |
| `generateClientKemKeys()` | Generate client-side KEM keys |
| `encryptV3EnvelopeBrowser(…)` | Encrypt an envelope (async gzip via `CompressionStream`) |
| `decryptV3EnvelopeBrowser(…)` | Decrypt a response envelope |

---

## Compatibility

| Component | v3 Browser | v3 Node | v2 (legacy, not wire-compatible) |
|---|---|---|---|
| Crypto | WebCrypto AES-GCM + `@noble` | `@noble` + `node:crypto` | `node-forge` + `crypto` |
| Streaming | Web Streams | Node streams | — (whole body buffered) |
| Providers | — | Vault / GCP KMS / Local | PEM files on disk |

### Protocol Detection

| Envelope has | Protocol | Key exchange |
|---|---|---|
| `v: 3` (and `eky`, `ekx`, `iv`, `ct`, `t`, `meta`) | **v3** | **ML-KEM-1024 ⊕ X25519** hybrid KEM (HKDF-SHA-384 combiner) |
| `epk` (and `iv`, `t`, `d`) | v2 | ECDH P-256 with ephemeral keys |
| `encryptedAESKey` (and `delta`, `tag`, `encryptedData`) | v1 | RSA-2048 OAEP SHA-256 |

v3 is version-explicit (`"v": 3`) — no duck-typing heuristics on key shape. v2/v1 envelopes are rejected by a v3 server with `E_BAD_ENVELOPE`.

### Core Files (v3 structure)

| File | Purpose |
|---|---|
| `src/core/index.ts` | Public core surface — envelope, KEM, replay, providers, streaming |
| `src/core/kem/hybrid-kem.ts` | ML-KEM-1024 + X25519 hybrid KEM, HKDF-SHA-384 combiner |
| `src/core/envelope.ts` | v3 envelope orchestration (encrypt/decrypt, AAD, replay gate) |
| `src/core/compression.ts` + `compression-policy.ts` | Policy-gated gzip + length-masking padding |
| `src/core/replay.ts` + `replay-redis.ts` | Session tokens, `MemoryReplayStore`, `RedisReplayStore` |
| `src/core/keys/provider.ts` + `vault.ts` + `gcp.ts` | `KeyProvider` interface + Vault/GCP KMS backends |
| `src/middleware/core.ts` | Transport-agnostic middleware engine |
| `src/middleware/express.ts` | Express adapter (`cs.middleware`) |
| `src/middleware/fastify.ts` / `koa.ts` / `next.ts` / `nest.ts` | Framework adapters |
| `src/client/browser.ts` + `browser-kem.ts` | Browser WebCrypto backend + envelope orchestration |
| `src/client/key-manager.ts` | `SecureClient` — fetch/rotate/openSession/re-handshake |

### Package Contents

```
crypto-secure/
├── src/                    # TypeScript source (v3)
├── dist/                   # tsup build output (CJS/ESM + .d.ts)
├── tests/                  # Vitest specs (44 tests)
├── README.md
├── LICENSE
├── package.json
├── tsup.config.ts
├── tsconfig.json
└── vitest.config.ts
```

---

## Payload Compression Impact

v3 compresses **only when it pays**, and always masks the result length.

### Policy (v3) vs unconditional (v2)

| Rule | v3 | v2 |
|---|---|---|
| Compress small payloads | No (<1 KB → `identity`) | Yes (always gzip) |
| Secret-bearing payloads | No (`password`, `token`, … → `identity`) | Yes (leak surface) |
| High-entropy payloads | No (skip) | Yes (wasted CPU) |
| Benefit check | Only if gzip ≤ 75 % of input | Always (0 % guard) |
| Length masking | + 0–200 B random padding | None |

### Expected reduction in `ct` size

| JSON Payload Size | Before (base64) | After (gzip + base64) | Reduction |
|---|---|---|---|
| 100 bytes | ~133 chars | ~133 chars (identity) | **~0%** (compress overhead) |
| 1 KB | ~1,365 chars | ~410 chars | **~70%** |
| 10 KB | ~13,650 chars | ~2,730 chars | **~80%** |
| 100 KB | ~136,500 chars | ~20,500 chars | **~85%** |
| 1 MB | ~1.37M chars | ~137K chars | **~90%** |

> Envelope overhead (fixed): **~2,200 chars** for v3 (`eky` 2088 + `ekx` 43 + `iv`/`t`/`meta`) vs **~214 chars** for v2 (ECDH) and **~449 chars** for v1 (RSA). The overhead becomes negligible above ~500 bytes; below that, v3 stays `identity` + padding.

### Wire size comparison by protocol

| Payload | RSA (v1) total | ECDH (v2) total | Hybrid PQC (v3) total |
|---|---|---|---|
| 100 bytes | ~582 chars | **~347 chars** | ~2,440 chars* (small → identity + mask) |
| 1 KB | ~859 chars | **~624 chars** | ~2,646 chars* |
| 10 KB | ~3,179 chars | **~2,944 chars** | ~2,940 chars (compressed)* |

\* v3 pays the ML-KEM ciphertext cost (2088 chars) on every envelope. It becomes a rounding error past ~50 KB.

### Real-world performance

| Scenario | Raw JSON | After gzip | v1 total | v2 total | v3 total | v3 overhead vs raw |
|---|---|---|---|---|---|---|
| **20 form fields** (simple POST) | ~0.4 KB | ~0.16 KB | ~0.61 KB | **~0.43 KB** | ~2.55 KB | **+540%** (tiny payload + KEM) |
| **50 × 10 users** (team list) | ~15 KB | ~2.5 KB | ~2.95 KB | **~2.71 KB** | ~4.85 KB | **+60%** |
| **50 × 100 users** (directory) | ~150 KB | ~22 KB | ~22.45 KB | **~22.21 KB** | ~24.35 KB | **+9%** |
| **50 users / page** (typical API) | ~75 KB | ~11 KB | ~11.45 KB | **~11.21 KB** | ~13.35 KB | **+15%** |
| **1 MB upload** (compressed) | 1 MB | ~0.10 MB | ~0.10 MB | **~0.10 MB** | ~0.102 MB | **~0.2%** |

> **Key takeaway:** v3 trades ~2 KB fixed overhead for **quantum resistance + replay protection + KMS externalization**. Above 100 KB the overhead is **<10%** and gzip still dominates. For tiny payloads (<1 KB) v3 stays cryptographically strong at the cost of the fixed KEM handshake — a deliberate security/bandwidth trade-off.

---

## Security Details

### Algorithms (v1 vs v2 vs v3)

| Component | v1 (RSA) | v2 (ECDH) | v3 (Hybrid PQC) |
|---|---|---|---|
| Key agreement | RSA-2048 OAEP SHA-256 | ECDH P-256 ephemeral | **ML-KEM-1024 ⊕ X25519** |
| Key derivation | Direct decryption | `SHA-256(shared ‖ "crypto-secure-ecdh-v2")` | `HKDF-SHA-384(mlShared‖xShared, salt, kid/epoch)` → envelope HKDF |
| Symmetric encryption | AES-256-GCM | AES-256-GCM | **AES-256-GCM** |
| IV | 12 B random | 12 B random | 12 B random |
| Authentication tag | 128-bit GCM | 128-bit GCM | **128-bit GCM (mand. AAD)** |
| Compression | gzip always | gzip always | **Policy-gated gzip + length mask** |
| Replay protection | None | Optional AAD | **Mandatory `sid` + monotonic `cn` in AAD** |
| Quantum resistance | None | None | **ML-KEM-1024 (FIPS 203)** |
| KMS support | PEM on disk | PEM on disk | **Vault / GCP KMS** |

### Security Properties

- **AEAD** — GCM provides confidentiality *and* integrity; any tamper with ciphertext, tag, or AAD is detected on open (`E_AUTH`).
- **Per-message forward secrecy (v2/v3)** — Every envelope generates a fresh KEM encapsulation + ephemeral X25519 keypair. Ephemeral private keys are wiped; compromising the server's long-term key does not decrypt past messages.
- **Hybrid strength** — The combiner only matches if *both* ML-KEM and X25519 secrets are correct — breaking either layer alone is not enough.
- **Fresh IV per message** — 12-byte random per envelope (chunked IV derivation in streaming mode).
- **Key encapsulation** — The envelope key is never transmitted. v1 wraps with RSA-OAEP; v2 derives via ECDH + SHA-256; v3 derives via ML-KEM ⊕ X25519 + HKDF.
- **Padding oracle immunity** — GCM is not vulnerable to padding oracles (unlike CBC).
- **Mandatory AAD binding** — `kid`/`sid`/`cn`/`epoch`/`ctx` are cryptographically bound to the ciphertext. Rewriting `meta.cn` on the wire breaks the tag.
- **Length masking** — 0–200 B of random padding hides the true compressed length from a network observer.
- **No plaintext on the wire** — Only the base64url envelope fields are transmitted.
- **Decompression bomb protection** — Gunzip output capped at 10 MB by default; plaintext size-checked before base64 decode.
- **Memory hygiene** — All derived keys/shared secrets are `Secret`-wrapped and wiped (`secureZero`) before return.

### What crypto-secure does NOT protect against

- **Side-channel attacks** (timing, power, cache) — not designed for HSM-level side-channel resistance.
- **Client-side XSS** — An attacker with JS execution can read plaintext after decryption.
- **Server-side key compromise (if KMS is misconfigured)** — v3's KMS model limits blast radius, but a fully compromised KMS still yields plaintext. Local dev provider must never be used in production.
- **v1 RSA mode has no forward secrecy** — past traffic is decryptable if the RSA key is stolen (v3 fixes this).
- **v2 until migration** — v2 envelopes remain ECDH-only and thus quantum-vulnerable; migrate clients to v3 for post-quantum guarantees.

---

## Testing / Benchmark / CI

- **Tests:** `npm test` (Vitest). Includes core, Express e2e, adapter e2e (Fastify/Koa/Next/Nest, mocked), decrypt/parse hardening + fuzz cases, a committed v3 golden interop vector (`tests/fixtures/v3-golden-vector.json`), browser WebCrypto smoke, and env-gated real Vault/GCP integration tests (`VAULT_ADDR`/`VAULT_TOKEN` or GCP env vars).
- **Benchmark:** `npx tsx scripts/bench-v3.ts` (v3 keygen/encrypt/decrypt round-trip; PQC-dominated).
- **CI:** `.github/workflows/ci.yml` runs typecheck + test + build + `npm pack --dry-run` on Node 20/22 (push/PR).

## Requirements

- **Node.js** ≥ 18 (uses `crypto`, `CompressionStream` in browsers, `node:` modules)
- **Express** 4.x/5.x, **Fastify** 5.x, **Koa** 2.x/3.x, **Next.js** 14+/15, **NestJS** 10/11 (peer deps, `optional`)
- **Browsers**: Chrome 80+, Firefox 110+, Safari 16.4+, Edge 80+ (requires `CompressionStream` + Web Crypto API)

---

## License

MIT License — see [LICENSE](LICENSE) for details.

# crypto-secure

**Post-quantum hybrid encryption library for Node.js/TypeScript apps.**  
Combines **ML-KEM-1024 (post-quantum) + X25519 (classical)** using an **HKDF-SHA-384 combiner**, then encrypts payloads with **AES-256-GCM**. Provides server middleware/adapters and a browser/Node client SDK (`SecureClient`) for encrypted request/response flows.

> **Current release line:** v3 (latest: **v3.1.0**). Includes v3 protocol hardening: signed keyset + TOFU pinning, replay protection, quotas/nonce/body limits, session revoke/refresh, tenant isolation hooks, audit/metrics hooks, Edge Shield, encrypted local keystore helpers, and Vault/GCP key-provider integrations (real KMS end-to-end tests are environment-gated).

**Transparent scope:** this library can reduce integration effort for encrypted API transport (Express/Fastify/Koa/Next/Nest + client), but it does **not** replace normal application security. You still must configure CORS/auth/validation, protect secrets/keys, secure deployment/logging, and review your threat model.

---

## Why crypto-secure?

In today's era of mass surveillance, data breaches, and API sniffing, **HTTPS alone is not enough**:

| Threat / gap | HTTPS only | With crypto-secure (when integrated correctly) |
|---|---|---|
| TLS terminates at proxy/load balancer | Payload may be plaintext inside internal network | Request/response payload remains encrypted at app layer (middleware decrypts inside app) |
| Hosting/cloud operator access to app traffic | Provider may see decrypted traffic at termination point | Provider sees ciphertext for protected API payloads; keys still must be managed securely (KMS/provider config) |
| Proxy/gateway compromise after TLS termination | Decrypted payload may be exposed | Payload stays encrypted until decrypted by your app with session/key material |
| Data logged/stored by app after decrypt | App can still log/store plaintext | Library does not prevent logging/storage; you must avoid persisting decrypted sensitive data |
| Insider/runtime memory access | Plaintext may exist in process memory | Decrypted data/keys can still exist in memory during use (library reduces exposure with key wiping, but cannot eliminate runtime access) |
| Store-now-decrypt-later (quantum) | Classical key exchange may be vulnerable in future | Hybrid ML-KEM-1024 + X25519 reduces this risk (defense-in-depth) |
| Replay / reordering of captured requests | App must implement protections | Built-in session + monotonic counter (`cn`) bound in AAD; replayed/reordered payloads are rejected |

**What it provides:** Beyond low-level crypto primitives, `crypto-secure` includes middleware and client helpers for encrypted request/response transport with less custom protocol code. You still need to configure and operate it securely (CORS, auth, key management, deployment hardening).

---

## Features

- **Hybrid post-quantum KEM** ? ML-KEM-1024 (FIPS 203) + X25519 with an HKDF-SHA-384 dual-PRF combiner bound to `kid`/`epoch`. The session key is strong if *either* layer holds ? defeats store-now-decrypt-later.
- **Authenticated encryption (AEAD)** ? AES-256-GCM prevents tampering, padding oracle attacks, and chosen-ciphertext attacks.
- **Mandatory replay protection** ? Every envelope carries `sid` + strictly-monotonic `cn` inside GCM AAD. Duplicates/rewinds are rejected (`E_REPLAY`) before heavy crypto.
- **Policy-gated compression + length masking** ? Plaintext is gzip-compressed only when safe/useful (size/entropy/secret-field policy). Random 0?200 B padding masks ciphertext length.
- **Drop-in middleware** ? `createExpressMiddleware({ provider })` auto-decrypts `req.body` and auto-encrypts `res.json()`. Built-in `GET /crypto-secure/keys`, `POST /crypto-secure/session`, `POST /crypto-secure/session/refresh`, `POST /crypto-secure/session/revoke`.
- **Browser client** ? Full Web Crypto + `@noble` implementation (React/Vue/Angular/vanilla). No `node:crypto` in the browser bundle.
- **Automated key & session manager** ? `SecureClient` fetches/validates keyset, opens session, owns counters, and re-handshakes on `E_STALE_KID` / `E_BAD_SESSION`. Supports TOFU pinning with optional persistent `PinStore`.
- **Fresh keys per message** ? Fresh ML-KEM encapsulation + X25519 ephemeral keypair per envelope (per-message forward secrecy).
- **Memory hygiene** ? `Secret` container + `secureZero()` wipe derived keys/shared secrets/intermediates.
- **Externalized key providers** ? `LocalKeyProvider` (dev-only, hard-fails in `NODE_ENV=production`), `VaultTransitProvider` (HashiCorp Vault Transit + KV v2), `GcpKmsAutokeyProvider`. Local provider supports rotation, grace dual-decrypt window, and kid kill-switch.
- **Session hardening** ? handshake nonce enforcement, per-sid/per-route quotas, max body/counter/message limits, session revoke/refresh, strict version/downgrade rejection, request-context AAD binding.
- **Tenant isolation** ? tenant-aware middleware hooks plus `tenantProvider` / `tenantReplayStore` selection and `NamespacedReplayStore` for per-tenant key/replay isolation.
- **Observability & validation hooks** ? audit events (`onAudit`) and metrics sink (`InMemoryMetricsSink`, `OtelMetricsSink`); optional `validatePayload` schema hook.
- **Edge/app-layer defenses** ? `createEdgeShield` middleware for recon scans/rate-limit/honeypot/audit; Nginx/WAF guidance in docs.
- **Encrypted local dev keystore** ? `saveEncryptedJson` / `loadEncryptedJson` (scrypt + AES-256-GCM) for at-rest local key material.
- **Streaming** ? 256 KiB chunked AEAD + Node stream pumps (O(chunk) memory).
- **Framework adapters** ? transport-agnostic core (`createMiddlewareCore`) for Express, Fastify, Koa, Next.js Route Handlers, NestJS.
- **Safety limits** ? decompression bomb protection (default 10 MB), pre-parse body-size guards, fail-closed envelope validation.

## Comparison: Traditional vs crypto-secure

| Aspect | Typical manual approach | crypto-secure (v3.1.0) |
|---|---|---|
| **Integration effort** | Custom crypto/protocol code, key handling, session/replay logic | Smaller integration using provided middleware + `SecureClient` (still requires CORS, auth, KMS/provider config, deployment hardening) |
| **Algorithm/design** | Often ad-hoc (sometimes AES-CBC/RSA patterns) | ML-KEM-1024 + X25519 (HKDF-SHA-384 combiner) + AES-256-GCM AEAD |
| **Request/response protection** | Manually implemented per endpoint | Middleware/client flow for encrypted request/response payloads (when mounted/used) |
| **Key exchange** | Hardcoded keys or custom PKI flow | Versioned keyset (`kid/epoch`) + signed keyset endpoint + TOFU pin option |
| **Forward secrecy** | Often missing | Fresh per-message KEM encapsulation + ephemeral X25519 |
| **Replay protection** | Often missing | Mandatory `sid + cn` replay checks (AAD-bound), fail-closed behavior |
| **Downgrade/version guards** | Usually custom | Strict version checks / fail-closed envelope validation |
| **Session controls** | Custom | Session open/refresh/revoke, handshake nonce, max-use/counter/body limits, quotas |
| **Tenant isolation** | Custom | Tenant resolver + tenant-scoped provider/replay selection hooks (`NamespacedReplayStore` supported) |
| **Observability/validation** | Custom | Audit hook + metrics sink (`InMemoryMetricsSink` / `OtelMetricsSink`) + payload validation hook |
| **Key management** | Manual files/env secrets | Provider abstraction: `LocalKeyProvider` (dev only), Vault Transit, GCP KMS integrations |
| **App-layer abuse controls** | Custom/WAF only | Optional `createEdgeShield` middleware + WAF/Nginx guidance (infra WAF still recommended) |
| **Frontend support** | Usually custom | Browser/Node `SecureClient` (Web Crypto + noble libs) |
| **What it does NOT replace** | - | TLS, authentication/authorization, secure infra, secrets management, logging/privacy controls, full security review |

---
## Post-Quantum Security: ML-KEM-1024 + X25519 (Hybrid KEM Combiner)

crypto-secure uses a **hybrid post-quantum key encapsulation** design: **ML-KEM-1024 (FIPS 203, post-quantum)** is combined with **X25519 (classical ECDH)**.

### Why hybrid?
- **Quantum threat (future):** Large-scale quantum computers could break classical public-key crypto (RSA/ECDH) using Shor's algorithm ("store now, decrypt later").
- **PQC maturity (present):** Post-quantum algorithms are standardized and strong, but hybrid keeps a proven classical fallback.
- **Defense in depth:** The session key is derived from **both** shared secrets. The data remains protected if **either** ML-KEM-1024 or X25519 remains secure.

### How it works in crypto-secure (v3)
1. Server publishes a versioned keyset (`kid`, `epoch`, ML-KEM public key, X25519 public key).
2. Client generates a fresh X25519 ephemeral keypair and encapsulates to the server ML-KEM public key.
3. Both shared secrets are combined with **HKDF-SHA-384** (dual-PRF combiner) bound to keyset context (`kid/epoch`).
4. The derived key encrypts the payload with **AES-256-GCM** (AEAD). AAD binds session/counter/context to prevent replay/tampering.

### What this gives you
- **Post-quantum resistance** against harvest-now/decrypt-later attacks.
- **Classical security** from X25519 even if PQC assumptions change.
- **Per-message forward secrecy** (fresh ephemeral X25519 + fresh KEM encapsulation per envelope).
- **Fail-closed key rotation** via `kid`/epoch validation (`E_STALE_KID` triggers client re-handshake).

## How It Works (Protocol)

### Wire Format (v3 - hybrid PQC)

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
| `v: 3` | **Version discriminator** | Only major version 3 is accepted. The reader never has to guess the format - v2/RSA envelopes can't be confused with v3. |
| `kid` | **Keyset ID** of the server KEM keys | The server looks the secret up by `kid`. A mismatch returns `E_STALE_KID` (client refetches `/crypto-secure/keys` and retries). Also bound into the HKDF info string. |
| `eky` | **ML-KEM-1024 ciphertext** (1568 B -> ~2088 base64url chars) | Post-quantum encapsulation output. One of the two inputs to the hybrid combiner - this is what blocks **store-now-decrypt-later** attacks. |
| `ekx` | **X25519 ephemeral public key** (32 B -> 43 chars) | Classical-layer ephemeral public key, fresh per envelope. The ephemeral *private* key is discarded after encryption -> per-message forward secrecy. The second combiner input. |
| `iv` | **AES-GCM nonce** (12 B -> 16 chars) | Random per envelope. Never reused with the same envelope key (the KEM root is unique per envelope, so this is structurally safe). Wiped after use. |
| `ct` | **AES-GCM ciphertext** (variable length) | The encrypted payload: JSON -> (gzip or identity) -> + random padding -> AES-256-GCM. This is the *only* field that holds the encrypted data. Key = `HKDF-SHA-384(MLShared||XShared)` -> `HKDF(envelope-enc/v1, "aes-256-gcm/enc")`. |
| `t` | **Authenticated tag** (16 B -> 24 chars) | GCM tag covering both `ct` **and** `meta` (via AAD). Any tamper -> `E_AUTH`. |
| `cd` | **Compression descriptor** | `"identity"` = raw JSON bytes were encrypted, `"gzip"` = gzipped first. The decryptor knows exactly which codec to undo. Gzip is only used when it saves >=25% and the payload has no secret-named keys / high-entropy data. |
| `pl` | **Padding length** (0-200 bytes) | Random trailing padding appended after compression. Masks the real ciphertext length so a network observer can't infer plaintext structure (CRIME/BREACH mitigation). The decryptor strips exactly `pl` bytes. |
| `meta.sid` | **Session ID** (from `POST /crypto-secure/session`) | Ties every envelope to a server-signed session token, verified per request. Part of the AAD - tampering with it breaks the tag. |
| `meta.cn` | **Monotonic counter** (starts at 1) | The server runs `checkAndAdvance(sid, cn)` *before* decrypting. Duplicates or rewinds -> `E_REPLAY`. Also part of the AAD - you can't just rewrite it on the wire. |

Key derivation, fully spelled out:

```text
OKM = HKDF-SHA-384(
        ML-KEM-1024 sharedSecret || X25519 sharedSecret ,
        salt  = "crypto-secure-v3/kem-combiner/v1",
        info  = kid/epoch
      )  -> 32 bytes

envelopeKey = HKDF-SHA-384(OKM,
                salt = "crypto-secure-v3/envelope-enc/v1",
                info = "aes-256-gcm/enc")

ct = AES-256-GCM-Encrypt(envelopeKey, iv, paddedPlaintext,
      aad = "CS3-a|| kid|| sid|| cn|| ctx")
```

The envelope key is **never stored or sent** - it exists only for the integer lifetime of `encryptV3Envelope`/`decryptV3Envelope` and is wiped via `secureZero`. The *long-term* secret (the server's KEM keypair) lives in Vault Transit (wrapped `cs3-kem` -> KV `secret/crypto-secure/kem/<kid>`), GCP KMS (`:encrypt` wrap -> blob store), or in-process memory for `LocalKeyProvider` (dev only).

The server keyset (fetched from `GET /crypto-secure/keys`) looks like:

```json
{
  "v": 3,
  "kid": "...",
  "epoch": 1,
  "createdAt": 1720000000000,
  "expiresAt": 1720086400000,
  "mlkem": "<base64url ML-KEM-1024 pk>",
  "x25519": "<base64url X25519 pk>"
}
```

### Encryption Flow (v3)

```mermaid
flowchart LR
    P["Plaintext JSON"] --> S["1. Serialize<br/>JSON.stringify"]
    S --> C{"2. Compression policy<br/>safe + useful?"}
    C -- "yes" --> GZ["gzip"]
    C -- "no" --> ID["identity"]
    GZ --> PAD["3. Pad<br/>+ 0-200B random"]
    ID --> PAD
    PAD --> AEAD["4. AES-256-GCM encrypt<br/>+ auth tag"]

    K1["X25519 ephemeral<br/>shared secret"] --> HKDF["HKDF-SHA-384 combiner<br/>salt: kem-combiner/v1<br/>info: kid + epoch"]
    K2["ML-KEM-1024 encapsulation<br/>shared secret"] --> HKDF
    HKDF --> AEAD

    AAD["5. AAD binds context<br/>kid, sid, cn, epoch, ctx"] --> AEAD
    AEAD --> OUT["6. v3 envelope<br/>kid, eky, ekx, iv, ct, t, meta"]
    OUT -. "wipe secrets" .-> Z["secureZero()"]

    classDef input fill:#E3F2FD,stroke:#1E88E5,color:#0D47A1,stroke-width:1px;
    classDef decision fill:#FFF8E1,stroke:#F9A825,color:#7A4F00,stroke-width:1px;
    classDef crypto fill:#E8F5E9,stroke:#43A047,color:#1B5E20,stroke-width:1px;
    classDef kem fill:#F3E5F5,stroke:#8E24AA,color:#4A148C,stroke-width:1px;
    classDef out fill:#E0F2F1,stroke:#00897B,color:#004D40,stroke-width:1px;
    class P,S,GZ,ID,PAD input;
    class C decision;
    class AEAD,AAD crypto;
    class K1,K2,HKDF kem;
    class OUT,Z out;
```

### Decryption Flow (v3)

```mermaid
flowchart TB
    ENV["v3 encrypted envelope"] --> PARSE["1. Parse + validate shape<br/>version, sizes, required fields"]
    PARSE --> TOK{"2. Session token valid?<br/>(signature + expiry)"}
    TOK -- "no" --> R1["Reject: E_BAD_SESSION"]
    TOK -- "yes" --> REPLAY{"3. Replay check<br/>checkAndAdvance(sid, cn)"}
    REPLAY -- "duplicate / rewind" --> R2["Reject: E_REPLAY<br/>(before heavy crypto)"]
    REPLAY -- "fresh" --> KEM["4. Decapsulate / derive key<br/>ML-KEM-1024 + X25519 -> HKDF"]
    KEM --> OPEN{"5. AES-256-GCM verify + decrypt<br/>AAD bound to context"}
    OPEN -- "tamper / mismatch" --> R3["Reject: E_AUTH"]
    OPEN -- "ok" --> POST["6. Remove padding + decompress<br/>(size-limited)"]
    POST --> OUT["Plaintext JSON"]

    classDef input fill:#E3F2FD,stroke:#1E88E5,color:#0D47A1,stroke-width:1px;
    classDef check fill:#FFF8E1,stroke:#F9A825,color:#7A4F00,stroke-width:1px;
    classDef good fill:#E8F5E9,stroke:#43A047,color:#1B5E20,stroke-width:1px;
    classDef bad fill:#FFEBEE,stroke:#E53935,color:#B71C1C,stroke-width:1px;
    class ENV,PARSE,POST,OUT input;
    class TOK,REPLAY,OPEN check;
    class KEM good;
    class R1,R2,R3 bad;
```

### Key Exchange & Session Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as SecureClient (Browser/Node)
    participant M as App Middleware (Express/Adapter)
    participant P as KeyProvider (Vault/GCP/Local)

    C->>M: GET /crypto-secure/keys
    M->>P: getKemKeyset() + sign/metadata
    P-->>M: keyset (kid, epoch, mlkem, x25519)
    M-->>C: keyset + sig + handshake nonce

    C->>M: POST /crypto-secure/session (clientKeyset + nonce)
    M->>P: verify/sign session token
    P-->>M: signed session token
    M-->>C: sid, token, exp, serverKeyset

    Note over C,M: Encrypted request/response (per-message envelope)
    C->>M: POST /api/data (x-cs-session + v3 envelope)
    M->>M: validate + replay check (sid, cn)
    M->>P: decapsulate / verify as needed
    P-->>M: shared secret / verification result
    M->>M: decrypt request -> handler -> encrypt response
    M-->>C: v3 encrypted response (new cn)
    C->>C: decrypt + validate response
```

Per-request crypto is O(1) handshake + O(length) AEAD. Counter/HKDF stay stateless across replicas - only the replay window is per-pod (memory) or shared (Redis).

---

## Architecture

```mermaid
flowchart TB
    subgraph CORE["Shared v3 protocol core"]
        P1["Hybrid KEM<br/>ML-KEM-1024 + X25519"]
        P2["HKDF-SHA-384 combiner<br/>bound to kid + epoch"]
        P3["AES-256-GCM AEAD<br/>AAD binds sid/cn/context"]
        P4["Compression policy<br/>+ length padding"]
        P5["Replay/session controls<br/>quotas, nonce, limits"]
    end

    subgraph SERVER["Server side (Node.js)"]
        S1["Core crypto modules<br/>envelope, replay, stream"]
        S2["Key providers<br/>Vault Transit / GCP KMS / Local(dev)"]
        S3["Middleware + adapters<br/>Express, Fastify, Koa, Next, Nest"]
        S4["Hardening hooks<br/>audit, metrics, validation, edge shield"]
    end

    subgraph CLIENT["Client side (Browser/Node)"]
        C1["SecureClient<br/>keyset fetch + session lifecycle"]
        C2["Envelope encrypt/decrypt<br/>Web Crypto + noble libs"]
        C3["Auto re-handshake<br/>on stale key/session errors"]
    end

    CORE --> SERVER
    CORE --> CLIENT
    S3 --> S1
    S1 --> S2
    S3 --> S4
    C1 --> C2

    classDef core fill:#F3E5F5,stroke:#8E24AA,color:#4A148C,stroke-width:1px;
    classDef server fill:#E3F2FD,stroke:#1E88E5,color:#0D47A1,stroke-width:1px;
    classDef client fill:#E8F5E9,stroke:#43A047,color:#1B5E20,stroke-width:1px;
    class P1,P2,P3,P4,P5 core;
    class S1,S2,S3,S4 server;
    class C1,C2,C3 client;
```

**Production topology (stateless scaling):**

```mermaid
flowchart LR
    subgraph C["Client app (Browser / Mobile / Node)"]
        C1["SecureClient<br/>session + keyset manager"]
        C2["Encrypt request / decrypt response"]
    end

    subgraph G["Edge / Gateway (optional)"]
        G1["TLS, routing, WAF/rate limits<br/>(transport + infra controls)"]
    end

    subgraph A["Your app server"]
        A1["crypto-secure middleware<br/>validate, replay-check, decrypt/encrypt"]
        A2["Business handlers"]
    end

    subgraph K["Key backend / controls"]
        K1["Vault / GCP KMS / Local(dev)"]
        K2["Audit + metrics + quotas"]
    end

    C1 --> C2
    C2 -->|"v3 encrypted payload + session headers"| G1
    G1 -->|"forward request"| A1
    A1 --> A2
    A1 <--> K1
    A1 --> K2
    A1 -->|"v3 encrypted response"| C2

    classDef client fill:#E8F5E9,stroke:#43A047,color:#1B5E20,stroke-width:1px;
    classDef edge fill:#FFF8E1,stroke:#F9A825,color:#7A4F00,stroke-width:1px;
    classDef app fill:#E3F2FD,stroke:#1E88E5,color:#0D47A1,stroke-width:1px;
    classDef key fill:#F3E5F5,stroke:#8E24AA,color:#4A148C,stroke-width:1px;
    class C1,C2 client;
    class G1 edge;
    class A1,A2 app;
    class K1,K2 key;
```

KDF context strings are static (`crypto-secure-v3/*`) - any replica decrypts any tenant's stream without shared local state.

---

## Quick Start (Copy-Paste, Local Dev)

This is the fastest way to verify the integration locally.

### 1) Install
```bash
npm install crypto-secure express cors
```

### 2) Backend (Express)
```ts
import express from "express";
import cors from "cors";
import { createExpressMiddleware, LocalKeyProvider } from "crypto-secure/server";

const app = express();

// IMPORTANT: allow crypto-secure headers through CORS
app.use(cors({
  origin: "http://localhost:5173", // your frontend URL
  allowedHeaders: ["Content-Type", "x-cs-session", "x-cs-version"],
  exposedHeaders: ["x-cs-error"],
}));

app.use(express.json({ limit: "2mb" }));

const provider = new LocalKeyProvider({ keysetTtlSec: 3600 }); // DEV ONLY (fails in production)

const cs = createExpressMiddleware({
  provider,
  securityProfile: "strict", // recommended
  requireSession: true,
});

// Mount built-in endpoints: GET /crypto-secure/keys, POST /crypto-secure/session, /refresh, /revoke
app.use(cs.middleware);

// Your normal route handler (receives decrypted req.body when session is used)
app.post("/api/hello", (req, res) => {
  res.json({ ok: true, received: req.body, sid: req.cs?.sid });
});

app.listen(3000, () => console.log("Server on http://localhost:3000"));
```

### 3) Frontend (Browser / Node client)
```ts
import { SecureClient } from "crypto-secure/client";

const client = new SecureClient({
  baseUrl: "http://localhost:3000", // backend origin
  // fetchFn: fetch, // optional; defaults to global fetch
});

const result = await client.sendSecure("/api/hello", { name: "Alice" }, { method: "POST" });
console.log(result); // decrypted JSON response
```

That's it. `SecureClient` automatically fetches the keyset, opens a session, encrypts the request, and decrypts the response.

---

## Backend Usage (Express)

### Install
```bash
npm install crypto-secure
# peer dep (install the framework you use)
npm install express
```

### Production Setup (Vault Transit - recommended)
Use Vault so private key material is not stored on your app filesystem.

**1. Start/configure Vault (dev example)**
```powershell
vault server -dev
$env:VAULT_ADDR="http://127.0.0.1:8200"
$env:VAULT_TOKEN="<root-or-app-token>"

# Enable transit (once)
vault secrets enable transit

# KEM wrapping key (encryption key)
vault write -f transit/keys/cs3-kem

# Session signing key (MUST be ed25519, not default aes256-gcm96)
vault write -f transit/keys/cs3-session type=ed25519
```

**2. Server code**
```ts
import express from "express";
import cors from "cors";
import { createExpressMiddleware, VaultTransitProvider } from "crypto-secure/server";

const app = express();
app.use(cors({
  origin: process.env.FRONTEND_ORIGIN,
  allowedHeaders: ["Content-Type", "x-cs-session", "x-cs-version"],
  exposedHeaders: ["x-cs-error"],
}));
app.use(express.json({ limit: "2mb" }));

const provider = new VaultTransitProvider({
  address: process.env.VAULT_ADDR!,
  token: process.env.VAULT_TOKEN!,
  transitPath: "transit",          // default
  kvPath: "secret",                // default (KV v2 mount)
  sessionKey: "cs3-session",       // ed25519 signing key
  kemKey: "cs3-kem",               // encryption key
});

const cs = createExpressMiddleware({
  provider,
  securityProfile: "strict",
  requireSession: true,
});

app.use(cs.middleware);
app.post("/api/data", (req, res) => res.json({ ok: true, echo: req.body }));

app.listen(3000);
```

### GCP KMS Provider (env-gated / production)
```ts
import { GcpKmsAutokeyProvider, InMemoryBlobStore } from "crypto-secure/server";

const provider = new GcpKmsAutokeyProvider({
  project: process.env.GCP_PROJECT_ID!,
  location: process.env.GCP_KMS_LOCATION ?? "global",
  keyRing: process.env.GCP_KMS_KEYRING!,
  signKeyId: process.env.GCP_KMS_SIGN_KEY!, // asymmetric signing key
  kemKeyId: process.env.GCP_KMS_KEM_KEY!,   // symmetric encrypt/decrypt key
  accessToken: process.env.GCP_ACCESS_TOKEN,  // or your token provider flow
  storage: new InMemoryBlobStore(),           // replace with durable blob store in production
});
```
> GCP setup requires: KMS API enabled, billing enabled on project, key ring + keys created, and service account role `Cloud KMS CryptoKey Encrypter/Decrypter`.

### Dev Setup (Local provider)
```ts
import { LocalKeyProvider } from "crypto-secure/server";
const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
// LocalKeyProvider is DEV ONLY and throws in NODE_ENV=production.
```

---

## Frontend Usage (Browser / Node)

### Install
```bash
npm install crypto-secure
```

### Basic usage
```ts
import { SecureClient } from "crypto-secure/client";

const client = new SecureClient({
  baseUrl: "https://api.example.com",
  // keysPath: "/crypto-secure/keys",      // default
  // sessionPath: "/crypto-secure/session", // default
  // pinning: "tofu",                      // optional
});

const data = await client.sendSecure("/api/profile", { userId: 123 }, { method: "POST" });
console.log(data);
```

### TOFU pin persistence (optional)
```ts
import { SecureClient } from "crypto-secure/client";

const client = new SecureClient({
  baseUrl: "https://api.example.com",
  pinning: "tofu",
  pinStore: {
    get: async (k) => localStorage.getItem(k),
    set: async (k, v) => localStorage.setItem(k, v),
  },
});
```

### What the client handles automatically
- Fetches server keyset (`GET /crypto-secure/keys`)
- Opens session (`POST /crypto-secure/session`)
- Encrypts request body and decrypts response body
- Maintains counters/session state
- Re-handshakes on stale key/session errors (`E_STALE_KID` / `E_BAD_SESSION`)

---

## Integration Checklist (Minimum Friction)

- **Use JSON body parser**: `app.use(express.json())` before routes that expect decrypted JSON.
- **CORS headers**: allow `Content-Type`, `x-cs-session`, `x-cs-version`; expose `x-cs-error` if you want to read it client-side.
- **Mount middleware early**: `app.use(cs.middleware)` before protected routes.
- **Use `SecureClient` for protected endpoints**: plain `fetch`/Axios calls will fail when `requireSession: true`.
- **Base URL/proxy**: in dev, set `baseUrl` to backend origin (or configure Vite/proxy consistently).
- **Vault key type**: `cs3-session` must be **`ed25519`** (signing). `cs3-kem` can be default transit encryption key.
- **Production**: do not use `LocalKeyProvider` in production (it throws).
- **Error codes**: `E_STALE_KID` / session errors trigger re-handshake in `SecureClient`; server may return 401/409 for stale/revoked session.
- **Do not commit secrets**: `.env`, service-account JSON, tokens must never be pushed.

## Troubleshooting

- **`401 missing/invalid session`**: client did not open session or token expired/revoked. Use `SecureClient` and ensure `/crypto-secure/session` is reachable.
- **`409 session bound to rotated keyset` / `E_STALE_KID`**: key rotated; `SecureClient` auto-retries once. If custom client, refetch keys + reopen session.
- **CORS preflight fails**: add `x-cs-session`, `x-cs-version` to `allowedHeaders`.
- **Vault `400 key type ... does not support signing`**: recreate `cs3-session` as `type=ed25519`.
- **Vault `400` on transit encrypt**: ensure transit is enabled, key exists, token/policy allows encrypt/decrypt, and key names match config.
- **GCP `PERMISSION_DENIED` / `SERVICE_DISABLED` / billing disabled**: enable KMS API, grant KMS role to service account, enable billing, create key ring/keys.
## v3.1.0 Hardening (implemented)

### Session endpoints / behavior
- `GET /crypto-secure/keys` - signed keyset + signing public key + handshake nonce.
- `POST /crypto-secure/session` - open session (client keyset), handshake nonce required in strict mode.
- `POST /crypto-secure/session/refresh` - refresh token/expiry for active session.
- `POST /crypto-secure/session/revoke` - revoke session.

### Middleware hardening options (examples)
```ts
createExpressMiddleware({
  provider,
  securityProfile: "strict",
  requireSession: true,
  strictVersion: true,
  requireHandshakeNonce: true,
  maxBodyBytes: 2_000_000,
  maxCounter: 2_000_000_000,
  sessionMaxUses: 100_000,
  perSidRateLimit: { windowMs: 60_000, max: 120 },
  perRouteRateLimit: { windowMs: 60_000, max: 1000 },
  requestCtx: ({ method, path }) => `${method} ${path}`, // bound into AAD
  validatePayload: (payload) => { /* schema validation; throw to reject */ },
  onAudit: (event) => console.log(event),
});
```

### Tenant isolation (provider + replay)
```ts
import { createMiddlewareCore, LocalKeyProvider, MemoryReplayStore } from "crypto-secure/server";

const core = createMiddlewareCore({
  provider: defaultProvider,
  replayStore: new MemoryReplayStore(),
  tenant: (req) => req.headers["x-tenant"] as string | undefined,
  tenantProvider: (tenant) => (tenant ? providersByTenant.get(tenant) : undefined),
  tenantReplayStore: (tenant) => (tenant ? replayByTenant.get(tenant) : undefined),
});
```

### OTel-ready metrics sink
```ts
import { OtelMetricsSink } from "crypto-secure/server";
// meter: OpenTelemetry Meter-like object with createCounter(name).add(value, attrs)
const metrics = new OtelMetricsSink(meter);
createExpressMiddleware({ provider, metrics });
```

### Edge Shield (app-layer recon defense)
`createEdgeShield()` blocks common recon/scanner probes at the app layer (backup protection).  
**Primary protection should still be WAF/Nginx/server rules.**

#### Basic usage
```ts
import { createEdgeShield } from "crypto-secure/server";

app.use(createEdgeShield());
```

#### Project-specific configuration (important)
Every project can have different sensitive paths. You can customize what to block:

```ts
import { createEdgeShield } from "crypto-secure/server";

app.use(createEdgeShield({
  blockedPaths: ["/.env", "/.git", "/config.json", "/private", "/internal-admin"], // project-specific paths
  honeypots: ["/admin/login", "/.env.bak", "/backup.zip"], // fake trap paths
  blockStatus: 404, // 404 (hide existence) or 403
  rateLimit: { windowMs: 60_000, max: 60 }, // per-IP request limit
  tempBan: { threshold: 8, windowMs: 10 * 60_000, banMs: 30 * 60_000 }, // temp-ban repeat scanners
  onAudit: (e) => console.log("[edge-shield]", e), // blocked_path/honeypot/rate_limit/scan_detected/temp_ban
}));
```

**How it works (simple):**
- Checks incoming request path.
- If path matches a blocked/honeypot path, returns `404` (or `403`) and logs an audit event.
- If an IP keeps probing/hitting limits, it can be temporarily banned.
- This is an **app-layer backup**; also block these paths in Nginx/Cloudflare/WAF and do not keep secrets in public web roots.

### Encrypted local dev keystore (at rest)
```ts
import { saveEncryptedJson, loadEncryptedJson } from "crypto-secure/server";
saveEncryptedJson({ path: "./.local/keystore.json.enc", passphrase: process.env.DEV_KEK! }, { kid, secret });
const data = loadEncryptedJson({ path: "./.local/keystore.json.enc", passphrase: process.env.DEV_KEK! });
```

Notes: GCP/Vault integration tests are env-gated (real credentials/services required). OSS-Fuzz/libFuzzer-grade infrastructure is external; in-repo fuzz tests/workflow/harness are included.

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

**Middleware options (core/Express, v3.1.0):** `provider` (required), `decryptRequestBody`/`encryptResponseBody` (default `true`), `requireSession` (default `false`, strict profile defaults to `true`), `securityProfile` (`"strict"` recommended), `replayStore`, `tenant`, `tenantProvider`, `tenantReplayStore`, `routes`, `sessionTtlSec`, `compressionMode`, `requestCtx`, `responseCtx`, `strictVersion`, `requireHandshakeNonce`, `maxBodyBytes`, `maxCounter`, `maxMessagesPerSession`, `sessionMaxUses`, `perSidRateLimit`, `perRouteRateLimit`, `rateLimit`, `validatePayload`, `onAudit`, `metrics`.

**Key server exports (v3.1.0):** `LocalKeyProvider`, `VaultTransitProvider`, `GcpKmsAutokeyProvider`, `MemoryReplayStore`, `NamespacedReplayStore`, `InMemoryMetricsSink`, `OtelMetricsSink`, `createEdgeShield`, `saveEncryptedJson` / `loadEncryptedJson`.

### Core (`crypto-secure`)

| Function | Description |
|---|---|
| `encryptV3Envelope(payload, { keyset, sid, cn, ctx? })` | Encrypts one envelope (hybrid KEM + AEAD) |
| `decryptV3Envelope(env, { secret, replayStore })` | Decrypts with replay check -> plaintext |
| `decryptV3EnvelopeWithRoot(env, opts, deriveRoot)` | KMS-native decapsulation path |
| `generateKemKeyset()` | Generates a hybrid KEM keyset + secret |
| `makeSessionToken(...)` / `verifySessionToken(...)` | Session issue/verify |
| `Secret`, `secureZero()` | Memory hygiene |
| `MemoryReplayStore`, `RedisReplayStore`, `StatelessReplayStore` | Replay stores |
| `VaultTransitProvider`, `GcpKmsAutokeyProvider`, `LocalKeyProvider` | KMS backends |

### Client-side (`crypto-secure/client`, browser/Node)

| Function | Description |
|---|---|
| `SecureClient` | Session/keyset manager: fetch keyset, open session, encrypt/decrypt, auto re-handshake. Supports `pinning: "tofu"` + optional `pinStore`. |
| `generateClientKemKeys()` | Generate client-side KEM keypair |
| `encryptV3EnvelopeBrowser(...)` | Encrypt envelope (browser-compatible async compression) |
| `decryptV3EnvelopeBrowser(...)` | Decrypt envelope (browser-compatible) |

---

## Compatibility

| Component | v3 (current) |
|---|---|
| Node.js | >= 18 (tested in CI on Node 20/22) |
| Browser | Modern browsers with Web Crypto + `CompressionStream`/DecompressionStream (Chrome/Edge/Firefox/Safari recent versions) |
| Server frameworks | Express middleware + adapters for Fastify/Koa/Next.js/NestJS |
| Key providers | `LocalKeyProvider` (dev only), `VaultTransitProvider`, `GcpKmsAutokeyProvider` |

### Protocol / Envelope Notes

| Envelope | Status |
|---|---|
| `v: 3` (`kid`, `eky`, `ekx`, `iv`, `ct`, `t`, `meta`) | Current v3 envelope format (supported) |
| v2 (`epk` / `d` etc.) | Legacy format - not wire-compatible with v3 middleware/client |
| v1 (`encryptedAESKey` / `encryptedData` etc.) | Legacy format - not wire-compatible with v3 middleware/client |

v3 envelopes are version-explicit and fail closed on invalid/unknown format.

---
## Payload Compression Impact

v3 compresses **only when it pays**, and always masks the result length.

### Compression policy (v3)

| Rule | v3 | v2 |
|---|---|---|
| Compress small payloads | No (<1 KB -> `identity`) | Yes (always gzip) |
| Secret-bearing payloads | No (`password`, `token`, ... -> `identity`) | Yes (leak surface) |
| High-entropy payloads | No (skip) | Yes (wasted CPU) |
| Benefit check | Only if gzip <= 75 % of input | Always (0 % guard) |
| Length masking | + 0-200 B random padding | None |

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
| 100 bytes | ~582 chars | **~347 chars** | ~2,440 chars* (small -> identity + mask) |
| 1 KB | ~859 chars | **~624 chars** | ~2,646 chars* |
| 10 KB | ~3,179 chars | **~2,944 chars** | ~2,940 chars (compressed)* |

\* v3 pays the ML-KEM ciphertext cost (2088 chars) on every envelope. It becomes a rounding error past ~50 KB.

### Real-world performance

| Scenario | Raw JSON | After gzip | v1 total | v2 total | v3 total | v3 overhead vs raw |
|---|---|---|---|---|---|---|
| **20 form fields** (simple POST) | ~0.4 KB | ~0.16 KB | ~0.61 KB | **~0.43 KB** | ~2.55 KB | **+540%** (tiny payload + KEM) |
| **50 x 10 users** (team list) | ~15 KB | ~2.5 KB | ~2.95 KB | **~2.71 KB** | ~4.85 KB | **+60%** |
| **50 x 100 users** (directory) | ~150 KB | ~22 KB | ~22.45 KB | **~22.21 KB** | ~24.35 KB | **+9%** |
| **50 users / page** (typical API) | ~75 KB | ~11 KB | ~11.45 KB | **~11.21 KB** | ~13.35 KB | **+15%** |
| **1 MB upload** (compressed) | 1 MB | ~0.10 MB | ~0.10 MB | **~0.10 MB** | ~0.102 MB | **~0.2%** |

> **Key takeaway:** v3 trades ~2 KB fixed overhead for **quantum resistance + replay protection + KMS externalization**. Above 100 KB the overhead is **<10%** and gzip still dominates. For tiny payloads (<1 KB) v3 stays cryptographically strong at the cost of the fixed KEM handshake - a deliberate security/bandwidth trade-off.

---

## Security Details

### Algorithms (v1 vs v2 vs v3)

| Component | v1 (RSA) | v2 (ECDH) | v3 (Hybrid PQC) |
|---|---|---|---|
| Key agreement | RSA-2048 OAEP SHA-256 | ECDH P-256 ephemeral | **ML-KEM-1024 + X25519 (HKDF-combined)** |
| Key derivation | Direct decryption | `SHA-256(shared || "crypto-secure-ecdh-v2")` | `HKDF-SHA-384(mlShared||xShared, salt, kid/epoch)` -> envelope HKDF |
| Symmetric encryption | AES-256-GCM | AES-256-GCM | **AES-256-GCM** |
| IV | 12 B random | 12 B random | 12 B random |
| Authentication tag | 128-bit GCM | 128-bit GCM | **128-bit GCM (mandatory AAD)** |
| Compression | gzip always | gzip always | **Policy-gated gzip + length mask** |
| Replay protection | None | Optional AAD | **Mandatory `sid` + monotonic `cn` in AAD (fail-closed replay checks)** |
| Quantum resistance | None | None | **ML-KEM-1024 (FIPS 203)** |
| KMS support | PEM on disk | PEM on disk | **Vault Transit / GCP KMS providers (plus dev-only local provider)** |

### Security Properties

- **AEAD** - GCM provides confidentiality and integrity; tampering with ciphertext, tag, or AAD fails decryption (`E_AUTH`).
- **Signed keyset + TOFU option (v3.1.0)** - keyset endpoint can be signed; client supports TOFU pinning and pin persistence.
- **Session controls (v3.1.0)** - handshake nonce, session refresh/revoke, max-use/counter/body limits, and per-route/per-session quotas.
- **Tenant isolation hooks (v3.1.0)** - tenant resolver can select tenant-specific provider/replay store; namespaced replay store supported.
- **Per-message forward secrecy (v2/v3)** - Every envelope generates a fresh KEM encapsulation + ephemeral X25519 keypair. Ephemeral private keys are wiped; compromising the server's long-term key does not decrypt past messages.
- **Hybrid strength** - The combiner only matches if *both* ML-KEM and X25519 secrets are correct - breaking either layer alone is not enough.
- **Fresh IV per message** - 12-byte random per envelope (chunked IV derivation in streaming mode).
- **Key encapsulation** - The envelope key is never transmitted. v1 wraps with RSA-OAEP; v2 derives via ECDH + SHA-256; v3 derives via ML-KEM  X25519 + HKDF.
- **Padding oracle immunity** - GCM is not vulnerable to padding oracles (unlike CBC).
- **Mandatory AAD binding** - `kid`/`sid`/`cn`/`epoch`/`ctx` are cryptographically bound to the ciphertext. Rewriting `meta.cn` on the wire breaks the tag.
- **Length masking** - 0-200 B of random padding hides the true compressed length from a network observer.
- **No plaintext on the wire** - Only the base64url envelope fields are transmitted.
- **Decompression bomb protection** - Gunzip output capped at 10 MB by default; plaintext size-checked before base64 decode.
- **Memory hygiene** - All derived keys/shared secrets are `Secret`-wrapped and wiped (`secureZero`) before return.

### What crypto-secure does NOT protect against

- **Side-channel attacks** (timing, power, cache) - not designed for HSM-level side-channel resistance.
- **Client-side XSS** - An attacker with JS execution can read plaintext after decryption.
- **Server-side key compromise / KMS misconfiguration** - KMS can limit key exposure, but a fully compromised KMS or compromised app runtime can still expose plaintext/data. `LocalKeyProvider` is dev-only and must not be used in production.
- **v1 RSA mode has no forward secrecy** - past traffic is decryptable if the RSA key is stolen (v3 fixes this).
- **v2 migration** - v2 envelopes are ECDH-only (no PQ layer). Migrate to v3 for hybrid post-quantum protection.

---

## Testing / Benchmark / CI

- **Tests:** `npm test` (Vitest). Covers core crypto/envelope/replay/stream, Express e2e, adapter e2e (Fastify/Koa/Next/Nest, mocked), hardening (version/downgrade, counters/quotas, nonce, revoke/refresh, schema validation, tenant isolation), fuzz/property cases, v3 golden interop vector (`tests/fixtures/v3-golden-vector.json`), browser WebCrypto smoke, and env-gated real Vault/GCP integration tests.
- **Fuzz:** `npm run fuzz` (in-repo property/fuzz test) + `scripts/fuzz-harness.mjs` + `.github/workflows/fuzz.yml`. (OSS-Fuzz/libFuzzer-grade infra is external.)
- **E2E:** Playwright smoke (`playwright.config.js`, `e2e/`, `.github/workflows/e2e.yml`).
- **Benchmark:** `npx tsx scripts/bench-v3.ts` (v3 keygen/encrypt/decrypt round-trip; PQC-dominated).
- **CI/Release:** `.github/workflows/ci.yml` (typecheck + test + build + pack dry-run), `.github/workflows/release.yml` (build/test/SBOM/provenance publish), CodeQL workflow included.

## Documentation

- [Security Hardening Guide](docs/security-hardening.md) - Edge Shield, WAF/Nginx rules, strict mode, operational checklist.
- [Migration Guide (v2 -> v3)](docs/migration-v2-to-v3.md) - migration notes and compatibility guidance.
- [Constant-Time Audit](docs/constant-time-audit.md) - constant-time review notes.
- [Constant-Time Audit Pass](docs/constant-time-audit-pass.md) - audit pass record.
- [DoS / Resource Exhaustion](docs/dos-resource-exhaustion.md) - body/header/field limits, quotas, rate limits, safe errors.
- [Key Rotation & Compromise Response](docs/key-rotation-and-compromise.md) - rotation, grace window, kid kill-switch, KMS notes.
- [Session Hardening](docs/session-hardening.md) - refresh/revoke, nonce, ckf binding, max-use/quota controls.
- [Error Leakage & Timing Safety](docs/error-leakage-and-timing.md) - safe errors, audit reasons, constant-time notes.
- [Supply Chain & Release Security](docs/supply-chain-security.md) - CI/CodeQL/Semgrep/Dependabot/SBOM/provenance.
- [Browser Runtime Hardening](docs/browser-runtime-hardening.md) - HTTPS/origin checks, TOFU pinning, CSP/XSS guidance.
- [Streaming Security](docs/streaming-security.md) - chunk limits, sequence/final AAD binding, backpressure/timeouts.
- [Assurance & Fuzzing](docs/assurance-and-fuzzing.md) - tests/fuzz/e2e/golden vectors and external OSS-Fuzz note.

## Requirements

- **Node.js** >= 18 (uses `crypto`, `CompressionStream` in browsers, `node:` modules)
- **Express** 4.x/5.x, **Fastify** 5.x, **Koa** 2.x/3.x, **Next.js** 14+/15, **NestJS** 10/11 (peer deps, `optional`)
- **Browsers**: Chrome 80+, Firefox 110+, Safari 16.4+, Edge 80+ (Web Crypto + CompressionStream support)

---

## Author & Developer

**Vineet Rana**  
_Node.js Backend Developer_

---

## License

This project is licensed under the **MIT License**.  
See the [LICENSE](LICENSE) file for details.

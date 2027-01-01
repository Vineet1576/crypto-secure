# Browser Runtime Hardening (v3.1.0)

## Implemented in code

- **SecureClient secure URL checks**:
  - HTTPS required by default for non-localhost base URLs.
  - `allowInsecureHttp` opt-in only for trusted local dev.
  - `allowedOrigins` allowlist option to prevent sending requests to unexpected origins.
- **TOFU keyset pinning** support (`pinning: "tofu"`) with optional `pinStore` persistence.
- **Browser crypto** uses Web Crypto / noble libraries (no Node private key material in browser bundle).

## Recommended browser usage

```ts
import { SecureClient } from "crypto-secure/client";

const client = new SecureClient({
  baseUrl: "https://api.example.com",
  pinning: "tofu",
  allowedOrigins: ["https://api.example.com"],
  pinStore: {
    get: async (k) => localStorage.getItem(k),
    set: async (k, v) => localStorage.setItem(k, v),
  },
});
```

## App-side recommendations (still required)

- Use strict CSP (limit script sources, avoid unsafe-inline where possible).
- Protect against XSS (this library cannot protect decrypted data inside a compromised page).
- Use CORS allowlists and secure cookie settings where applicable.
- Avoid logging decrypted payloads/tokens in browser console/storage.
- For sensitive apps, isolate crypto/network logic in a Web Worker (app architecture choice).

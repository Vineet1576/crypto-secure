/**
 * crypto-secure v3 ΓÇö HashiCorp Vault (Community) Transit + KV provider.
 *
 * Free and production-grade (no managed-cloud bill):
 *  - session token signing ΓåÆ Vault Transit sign (key=`cs3-session`)
 *  - KEM secret at rest    ΓåÆ Vault Transit encrypt_data (key=`cs3-kem`)
 *    with the base64 wrapped ciphertext stored in KV v2 at
 *    `secret/crypto-secure/kem/<kid>`
 *
 * Vault must be reachable; on cold start with an empty mount the provider
 * generates a LOCAL keyset, wraps it via Transit, and persists it. The
 * unwrapped secret never persists on the application filesystem.
 *
 * Required Vault policy (minimal):
 *   path "transit/keys/cs3-session"         capabilities = ["read","update"]
 *   path "transit/keys/cs3-kem"              capabilities = ["read","update"]
 *   path "transit/sign/cs3-session"          capabilities = ["update"]
 *   path "transit/encrypt/cs3-kem"           capabilities = ["update"]
 *   path "transit/decrypt/cs3-kem"           capabilities = ["update"]
 *   path "secret/data/crypto-secure/*"       capabilities = ["create","read","update"]
 */
import { E, CryptoSecureError } from "../errors";
import { utf8ToBytes, fromB64u, toB64u } from "../encoding";
import { secureZero, Secret } from "../memory";
import {
  generateKemKeyset,
  decapsulate as kemDecapsulate,
  type KemKeyset,
  type KemKeysetSecret,
} from "../kem/hybrid-kem";
import type { KeyProvider, SignRequest } from "./provider";

const KV_PREFIX = "secret/data/crypto-secure/kem";

function toB64Std(bytes: Uint8Array): string { return Buffer.from(bytes).toString('base64'); }
function fromB64Std(s: string): Uint8Array { return new Uint8Array(Buffer.from(s, 'base64')); }

export interface VaultTransitOptions {
  /** Vault address, e.g. http://127.0.0.1:8200 */
  address: string;
  /** Token with the policy above (AppRole etc. in production). */
  token: string;
  /** Transit key name for session signing. Default cs3-session */
  sessionKey?: string;
  /** Transit key name for KEM secret wrap. Default cs3-kem */
  kemKey?: string;
  /** Token header name ΓÇö Vault standard is X-Vault-Token. */
  namespace?: string;
  /** fetchFn for testability / custom transport. */
  fetchFn?: typeof fetch;
  /** Local fallback TTL for a generated keyset (seconds). */
  keysetTtlSec?: number;
  /** When set, only use the CURRENT KV keyset (no local genesis fallback). */
  strict?: boolean;
}

export class VaultTransitProvider implements KeyProvider {
  readonly name = "vault";

  private token: string;
  private address: string;
  private sessionKey: string;
  private kemKey: string;
  private ns?: string;
  private fetchFn: typeof fetch;
  private ttl: number;
  private strict: boolean;
  private cache: { keyset: KemKeyset; secret: KemKeysetSecret } | null = null;

  constructor(opts: VaultTransitOptions) {
    if (!opts.address || !opts.token) {
      throw new CryptoSecureError(E.KEY_PROVIDER, "VaultTransitProvider requires address+token");
    }
    this.address = opts.address.replace(/\/+$/, "");
    this.token = opts.token;
    this.sessionKey = opts.sessionKey ?? "cs3-session";
    this.kemKey = opts.kemKey ?? "cs3-kem";
    this.ns = opts.namespace;
    this.fetchFn = opts.fetchFn ?? ((globalThis as unknown as { fetch: typeof fetch }).fetch);
    if (typeof this.fetchFn !== "function") {
      throw new CryptoSecureError(E.KEY_PROVIDER, "VaultTransitProvider needs a fetch implementation");
    }
    this.ttl = opts.keysetTtlSec ?? 86_400;
    this.strict = opts.strict ?? false;
  }

  // ΓöÇΓöÇΓöÇ keys ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ

  async getKemKeyset(): Promise<KemKeyset> {
    if (this.cache && this.cache.keyset.expiresAt > Date.now()) return this.cache.keyset;
    const fetched = await this.readFromVault().catch(() => null);
    if (fetched) {
      this.cache = fetched;
      return fetched.keyset;
    }
    if (this.strict) {
      throw new CryptoSecureError(E.KEY_PROVIDER, "Vault has no keyset (strict mode)");
    }
    // Genesis: generate locally and persist wrapped.
    const genesis = generateKemKeyset({ ttlSec: this.ttl });
    await this.persistWrapped(genesis);
    this.cache = genesis;
    return genesis.keyset;
  }

  async getKemSecret(kid: string): Promise<KemKeysetSecret | null> {
    // Secret lives wrapped in Vault; LocalKeyProvider-style raw access is only
    // used when an in-memory cache happens to be populated (e.g. this process
    // generated it). Prefer decrypt-path via decapsulate().
    if (this.cache?.keyset.kid === kid) return this.cache.secret;
    return null;
  }

  async decapsulate(
    kid: string,
    encap: { eky: string; ekx: string; kid: string; epoch: number },
  ): Promise<Secret> {
    const unwrapped = await this.unwrapForKid(kid);
    try {
      return kemDecapsulate(unwrapped, encap);
    } finally {
      secureZero(unwrapped.mlkem);
      secureZero(unwrapped.x25519);
    }
  }

  // ΓöÇΓöÇΓöÇ signing ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ

  async sign(req: SignRequest): Promise<Uint8Array> {
    // Vault Transit sign: POST /v1/transit/sign/<key>
    const res = await this.vaultFetch(
      `transit/sign/${this.sessionKey}`,
      "POST",
      { input: toB64Std(req.bytes) },
    );
    const dto = (await res.json()) as { data?: { signature?: string } };
    const sig = dto.data?.signature;
    if (!sig) throw new CryptoSecureError(E.KEY_PROVIDER, "Vault sign rejected");
    // Vault signature format: vault:v1:<base64>
    const b64 = sig.split(":").at(-1);
    if (!b64) throw new CryptoSecureError(E.KEY_PROVIDER, "Vault sign format unexpected");
    return fromB64Std(b64);
  }

  async verify(req: { keyRef: string; bytes: Uint8Array; sig: Uint8Array }): Promise<boolean> {
    const expected = await this.sign({ keyRef: req.keyRef, bytes: req.bytes });
    if (expected.length !== req.sig.length) return false;
    let diff = 0;
    for (let i = 0; i < expected.length; i++) diff |= expected[i]! ^ req.sig[i]!;
    return diff === 0;
  }

  // ΓöÇΓöÇΓöÇ persistence ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ

  private async persistWrapped(input: { keyset: KemKeyset; secret: KemKeysetSecret }): Promise<void> {
    const payload = JSON.stringify({
      keyset: input.keyset,
      mlkem: toB64u(input.secret.mlkem),
      x25519: toB64u(input.secret.x25519),
    });
    const res = await this.vaultFetch(
      `transit/encrypt/${this.kemKey}`,
      "POST",
      { plaintext: toB64Std(utf8ToBytes(payload)) },
    );
    const dto = (await res.json()) as { data?: { ciphertext?: string } };
    const ciphertext = dto.data?.ciphertext;
    if (!ciphertext) throw new CryptoSecureError(E.KEY_PROVIDER, "Vault transit encrypt rejected");
    // Store wrapped doc in KV v2 (per-kid) + latest pointer.
    const entry = { wrapped: ciphertext, keyset: input.keyset };
    await this.vaultFetch(`${KV_PREFIX}/${input.keyset.kid}`, "POST", { data: entry });
    await this.vaultFetch(`${KV_PREFIX}/latest`, "POST", { data: entry });
    // Cache the live keyset (secret stays in memory for this process only).
    this.cache = input;
  }

  private async readFromVault(): Promise<{ keyset: KemKeyset; secret: KemKeysetSecret } | null> {
    // Scan latest entry only ΓÇö the middleware doesn't need history today; the
    // newest KV version is the current keyset (rotation = new kid entry).
    const res = await this.vaultFetch(`${KV_PREFIX}/latest`, "GET", null);
    if (!res.ok) return null;
    const dto = (await res.json()) as {
      data?: { data?: { wrapped?: string; keyset?: KemKeyset } };
    };
    const record = dto.data?.data;
    if (!record?.wrapped || !record?.keyset) return null;
    const unwrapped = await this.transitDecrypt(record.wrapped);
    try {
      const payload = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(unwrapped),
      ) as { keyset: KemKeyset; mlkem: string; x25519: string };
      return {
        keyset: payload.keyset,
        secret: {
          kid: payload.keyset.kid,
          epoch: payload.keyset.epoch,
          mlkem: fromB64u(payload.mlkem),
          x25519: fromB64u(payload.x25519),
        },
      };
    } finally {
      secureZero(unwrapped);
    }
  }

  private async unwrapForKid(kid: string): Promise<KemKeysetSecret> {
    if (this.cache?.keyset.kid === kid) return this.cache.secret;
    const res = await this.vaultFetch(`${KV_PREFIX}/${kid}`, "GET", null);
    if (!res.ok) throw new CryptoSecureError(E.STALE_KID, "Vault KV entry not found");
    const dto = (await res.json()) as {
      data?: { data?: { wrapped?: string; keyset?: KemKeyset } };
    };
    const record = dto.data?.data;
    if (!record?.wrapped || !record?.keyset) throw new CryptoSecureError(E.STALE_KID, "KV entry incomplete");
    const unwrapped = await this.transitDecrypt(record.wrapped);
    try {
      const payload = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(unwrapped),
      ) as { keyset: KemKeyset; mlkem: string; x25519: string };
      return {
        kid: payload.keyset.kid,
        epoch: payload.keyset.epoch,
        mlkem: fromB64u(payload.mlkem),
        x25519: fromB64u(payload.x25519),
      };
    } finally {
      secureZero(unwrapped);
    }
  }

  private async transitDecrypt(ciphertext: string): Promise<Uint8Array> {
    const res = await this.vaultFetch(`transit/decrypt/${this.kemKey}`, "POST", { ciphertext });
    const dto = (await res.json()) as { data?: { plaintext?: string } };
    const plain = dto.data?.plaintext;
    if (!plain) throw new CryptoSecureError(E.KEY_PROVIDER, "Vault transit decrypt rejected");
    return fromB64u(plain);
  }

  private async vaultFetch(path: string, method: string, body: unknown): Promise<Response> {
    const headers: Record<string, string> = {
      "X-Vault-Token": this.token,
      "content-type": "application/json",
    };
    if (this.ns) headers["X-Vault-Namespace"] = this.ns;
    const res = await this.fetchFn(`${this.address}/v1/${path}`, {
      method,
      headers,
      body: body === null || body === undefined ? undefined : JSON.stringify(body),
    } as RequestInit);
    if (!res.ok && method !== "GET") {
      throw new CryptoSecureError(E.KEY_PROVIDER, `Vault ${method} ${path} failed (${res.status})`);
    }
    return res;
  }

  dispose(): void {
    this.cache = null;
  }
}

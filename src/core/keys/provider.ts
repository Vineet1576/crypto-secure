/**
 * crypto-secure v3 — key management abstraction.
 *
 * A `KeyProvider` is the single source of truth for:
 *  - the public KEM keyset every client encrypts against
 *  - the server secret material needed to decapsulate envelopes
 *    (KMS-held: returns `null` — vault/KMS unwrap operates server-side)
 *  - session-token signing and verification
 *
 * Backends (built in this order):
 *  - LocalKeyProvider   — dev/in-process only; HARD-FAILS in production
 *  - VaultTransitProvider — HashiCorp Vault Transit (free, prod-grade)
 *  - GcpKmsAutokeyProvider — Google Cloud KMS always-free tier
 */
import { E, CryptoSecureError } from "../errors";
import { utf8ToBytes, constantTimeEqual } from "../encoding";
import { randomBytes, secureZero } from "../memory";
import {
  generateKemKeyset,
  decapsulate as kemDecapsulate,
  type KemKeyset,
  type KemKeysetSecret,
} from "../kem/hybrid-kem";
import type { Secret } from "../memory";

export interface SignRequest {
  keyRef: string;
  bytes: Uint8Array;
}

export interface KeyProvider {
  readonly name: string;
  /** Current public keyset for clients to encrypt against. */
  getKemKeyset(): Promise<KemKeyset>;
  /**
   * Secret material for envelope decapsulation.
   *
   * Return the secret for locally-held keys, or `null` when decapsulation
   * happens inside the provider (KMS/Vault-held keys) — in that case the
   * provider must expose `decapsulate` instead.
   */
  getKemSecret(kid: string): Promise<KemKeysetSecret | null>;
  /** Sign arbitrary server-controlled bytes (session tokens). */
  sign(req: SignRequest): Promise<Uint8Array>;
  /** Verify a signature over `bytes`. */
  verify(req: { keyRef: string; bytes: Uint8Array; sig: Uint8Array }): Promise<boolean>;
  /**
   * KMS-native decapsulation when the raw secret is never exposed
   * (envelope-wrapped at rest in Vault/GCP KMS). When present, the
   * middleware prefers it over `getKemSecret`.
   */
  decapsulate?(
    kid: string,
    encap: { eky: string; ekx: string; kid: string; epoch: number },
  ): Promise<Secret>;
  /** Release any in-memory secret material. */
  dispose?(): void | Promise<void>;
}

export const KMS_HELD = "kms-held" as const;

/** Dev-only provider: keys live in process memory, HMAC-SHA-256 tokens. */
export class LocalKeyProvider implements KeyProvider {
  readonly name = "local";

  private devSecret!: Uint8Array;
  private current: { keyset: KemKeyset; secret: KemKeysetSecret } | null = null;
  private ttl: number;

  constructor(opts?: { devSecret?: Uint8Array; keysetTtlSec?: number }) {
    if (LocalKeyProvider.isProductionEnv()) {
      throw new CryptoSecureError(
        E.DEV_ONLY,
        "LocalKeyProvider refuses to run with NODE_ENV=production — " +
          "use a KeyProvider backed by a KMS (Vault Transit or cloud KMS)",
      );
    }
    this.devSecret = opts?.devSecret ?? randomBytes(32);
    this.ttl = opts?.keysetTtlSec ?? 86_400;
  }

  static isProductionEnv(): boolean {
    return typeof process !== "undefined" && process.env?.NODE_ENV === "production";
  }

  async getKemKeyset(): Promise<KemKeyset> {
    if (this.current && this.current.keyset.expiresAt < Date.now()) this.current = null;
    if (!this.current) this.current = generateKemKeyset({ ttlSec: this.ttl });
    return this.current.keyset;
  }

  async getKemSecret(kid: string): Promise<KemKeysetSecret | null> {
    if (this.current && this.current.keyset.kid === kid) return this.current.secret;
    return null;
  }

  /** Local decapsulation (in-memory keys). */
  async decapsulate(
    kid: string,
    encap: { eky: string; ekx: string; kid: string; epoch: number },
  ): Promise<Secret> {
    const secret = await this.getKemSecret(kid);
    if (!secret) {
      throw new CryptoSecureError(E.STALE_KID, "keyset not held locally");
    }
    return kemDecapsulate(secret, encap);
  }

  async sign(req: SignRequest): Promise<Uint8Array> {
    this.assertHmacAvailable();
    const { createHmac, createHash } = await import("node:crypto");
    const h = createHmac("sha256", Buffer.from(this.devSecret));
    h.update(
      createHash("sha256").update(utf8ToBytes(`cs3/${req.keyRef}/`)).digest(),
    );
    h.update(req.bytes);
    return new Uint8Array(h.digest());
  }

  async verify(req: { keyRef: string; bytes: Uint8Array; sig: Uint8Array }): Promise<boolean> {
    const expected = await this.sign(req);
    return constantTimeEqual(expected, req.sig);
  }

  /** Public token helper (used by middleware session endpoint). */
  async tokenSignKeyRef(): Promise<string> {
    return "cs3_hmac_dev_v1";
  }

  rotateKeyset(): void {
    this.current = null;
  }

  dispose(): void {
    secureZero(this.devSecret);
    this.devSecret = new Uint8Array(1);
    this.current = null;
  }

  private assertHmacAvailable(): void {
    if (this.devSecret.length === 0) {
      throw new CryptoSecureError(E.KEY_PROVIDER, "provider disposed");
    }
  }
}

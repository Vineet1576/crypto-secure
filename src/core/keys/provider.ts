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
import { ed25519 } from "@noble/curves/ed25519.js";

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
  /** Optional public key for verifying signed keysets (Ed25519, base64url). */
  getKeysetSigningPublicKey?(): Promise<{ alg: "ed25519"; publicKey: string } | null>;
  /** Optional keyset signature (Ed25519, base64url) over keysetSigningBytes(). */
  signKeyset?(keyset: KemKeyset): Promise<string | null>;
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
  private keysetSignPriv!: Uint8Array;
  private keysetSignPub!: Uint8Array;
  private current: { keyset: KemKeyset; secret: KemKeysetSecret } | null = null;
  private previous: { keyset: KemKeyset; secret: KemKeysetSecret } | null = null;
  private ttl: number;
  private disabledKids = new Set<string>();
  private rotationTimer?: ReturnType<typeof setInterval>;
  private rotationMeta: Array<{ kid: string; epoch: number; createdAt: number; retiredAt?: number; disabled?: boolean }> = [];

  private onAudit?: (event: { kind: "rotation" | "kill_kid"; kid?: string; epoch?: number; at: number }) => void;
  constructor(opts?: { devSecret?: Uint8Array; keysetTtlSec?: number; rotationIntervalSec?: number; onAudit?: (event: { kind: "rotation" | "kill_kid"; kid?: string; epoch?: number; at: number }) => void }) {
    if (LocalKeyProvider.isProductionEnv()) {
      throw new CryptoSecureError(
        E.DEV_ONLY,
        "LocalKeyProvider refuses to run with NODE_ENV=production - " +
          "use a KeyProvider backed by a KMS (Vault Transit or cloud KMS)",
      );
    }
    this.devSecret = opts?.devSecret ?? randomBytes(32);
    this.keysetSignPriv = randomBytes(32);
    this.keysetSignPub = ed25519.getPublicKey(this.keysetSignPriv);
    this.ttl = opts?.keysetTtlSec ?? 86_400;
    this.onAudit = opts?.onAudit;
    if (opts?.rotationIntervalSec && opts.rotationIntervalSec > 0) {
      this.rotationTimer = setInterval(() => { try { this.rotateKeyset(); } catch {} }, opts.rotationIntervalSec * 1000);
      (this.rotationTimer as any).unref?.();
    }
  }

  static isProductionEnv(): boolean {
    return typeof process !== "undefined" && process.env?.NODE_ENV === "production";
  }

  async getKemKeyset(): Promise<KemKeyset> {
    if (this.current && this.current.keyset.expiresAt < Date.now()) this.rotateKeyset();
    if (!this.current) {
      this.current = generateKemKeyset({ ttlSec: this.ttl });
      this.rotationMeta.push({ kid: this.current.keyset.kid, epoch: this.current.keyset.epoch ?? 1, createdAt: Date.now() });
    }
    return this.current.keyset;
  }

  async getKemSecret(kid: string): Promise<KemKeysetSecret | null> {
    if (this.disabledKids.has(kid)) return null;
    if (this.current && this.current.keyset.kid === kid) return this.current.secret;
    if (this.previous && this.previous.keyset.kid === kid) return this.previous.secret; // dual-decrypt grace window
    return null;
  }

  /** Local decapsulation (in-memory keys). */
  async decapsulate(
    kid: string,
    encap: { eky: string; ekx: string; kid: string; epoch: number },
  ): Promise<Secret> {
    if (this.disabledKids.has(kid)) {
      throw new CryptoSecureError(E.STALE_KID, "key id disabled", { retryable: true });
    }
    const secret = await this.getKemSecret(kid);
    if (!secret) {
      throw new CryptoSecureError(E.STALE_KID, "keyset not held locally", { retryable: true });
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

  async getKeysetSigningPublicKey(): Promise<{ alg: "ed25519"; publicKey: string } | null> {
    return { alg: "ed25519", publicKey: b64u(this.keysetSignPub) };
  }

  async signKeyset(keyset: KemKeyset): Promise<string | null> {
    const sig = ed25519.sign(keysetSigningBytes(keyset), this.keysetSignPriv);
    return b64u(sig);
  }

  /** Public token helper (used by middleware session endpoint). */
  async tokenSignKeyRef(): Promise<string> {
    return "cs3_hmac_dev_v1";
  }

  rotateKeyset(): void {
    if (this.current) {
      const prev = this.current;
      const m = this.rotationMeta.find((x) => x.kid === prev.keyset.kid && !x.retiredAt);
      if (m) m.retiredAt = Date.now();
      this.previous = prev; // dual-decrypt grace window (previous kid still decryptable until kill/replace)
    }
    this.current = generateKemKeyset({ ttlSec: this.ttl });
    const meta = { kid: this.current.keyset.kid, epoch: this.current.keyset.epoch ?? 1, createdAt: Date.now() };
    this.rotationMeta.push(meta);
    this.onAudit?.({ kind: "rotation", kid: meta.kid, epoch: meta.epoch, at: meta.createdAt });
  }

  /** Kill-switch: disable a kid from being used for decrypt. */
  killKid(kid: string): void {
    this.disabledKids.add(kid);
    const m = this.rotationMeta.find((x) => x.kid === kid);
    if (m) m.disabled = true;
    if (this.current?.keyset.kid === kid) this.current = null;
    if (this.previous?.keyset.kid === kid) this.previous = null;
    this.onAudit?.({ kind: "kill_kid", kid, at: Date.now() });
  }

  getRotationMetadata() {
    return { activeKid: this.current?.keyset.kid ?? null, previousKid: this.previous?.keyset.kid ?? null, disabledKids: [...this.disabledKids], history: [...this.rotationMeta] };
  }

  dispose(): void {
    if (this.rotationTimer) clearInterval(this.rotationTimer);
    secureZero(this.devSecret);
    secureZero(this.keysetSignPriv);
    this.devSecret = new Uint8Array(1);
    this.keysetSignPriv = new Uint8Array(1);
    this.current = null;
    this.previous = null;
  }

  private assertHmacAvailable(): void {
    if (this.devSecret.length === 0) {
      throw new CryptoSecureError(E.KEY_PROVIDER, "provider disposed");
    }
  }
}

function b64u(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function keysetSigningBytes(keyset: KemKeyset): Uint8Array {
  // Canonical, domain-separated representation (stable field order)
  const canon = JSON.stringify({
    v: keyset.v,
    kid: keyset.kid,
    epoch: keyset.epoch,
    mlkem: keyset.mlkem,
    x25519: keyset.x25519,
    expiresAt: keyset.expiresAt ?? 0,
  });
  return utf8ToBytes("crypto-secure-v3/keyset/v1\n" + canon);
}

export async function signKeyset(provider: KeyProvider, keyset: KemKeyset): Promise<string | null> {
  if (typeof provider.signKeyset === "function") {
    return provider.signKeyset(keyset);
  }
  return null;
}

export function verifyKeysetSignatureEd25519(keyset: KemKeyset, sigB64u: string, publicKeyB64u: string): boolean {
  try {
    const b64s = sigB64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (sigB64u.length % 4)) % 4);
    const b64p = publicKeyB64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (publicKeyB64u.length % 4)) % 4);
    const sig = new Uint8Array(Buffer.from(b64s, "base64"));
    const pub = new Uint8Array(Buffer.from(b64p, "base64"));
    return ed25519.verify(sig, keysetSigningBytes(keyset), pub);
  } catch {
    return false;
  }
}

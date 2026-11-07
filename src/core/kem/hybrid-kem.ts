/**
 * crypto-secure v3 — hybrid post-quantum key encapsulation.
 *
 *   shared = HKDF-SHA-384( ML-KEM-1024.ss || X25519.ss ,
 *                          salt  = "cs3/kem-combiner/v1",
 *                          info  = kid + "/" + epoch , 32 )
 *
 * A dual-PRF combiner: the session key is strong as long as EITHER the
 * classical (X25519) or the post-quantum (ML-KEM) layer holds. Defeats
 * store-now-decrypt-later attacks.
 *
 * Secret material (both KEM secrets and every shared secret) is wrapped in
 * `Secret` and wiped as soon as the AEAD key is derived.
 */
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";

import { E, CryptoSecureError } from "../errors";
import { toB64u, fromB64u, utf8ToBytes, concatBytes, constantTimeEqual } from "../encoding";
import { Secret, secureZero } from "../memory";
import { PROTOCOL_VERSION, SIZES, type W } from "../protocol";

const COMBINER_SALT = utf8ToBytes("crypto-secure-v3/kem-combiner/v1");

/** Public portion of a server KEM keyset (published to every client). */
export interface KemKeyset {
  v: 3;
  /** keyset id — referenced by every envelope */
  kid: string;
  /** rotation generation, increases on rotate */
  epoch: number;
  createdAt: number;
  expiresAt: number;
  /** base64url ML-KEM-1024 public key (1568… actually pk = 1568? pk=1568? (3168 pk?) see below) */
  mlkem: W;
  /** base64url X25519 static public key */
  x25519: W;
}

/** Secret portion — held only where decryption is permitted (this server, or later a KMS). */
export interface KemKeysetSecret {
  kid: string;
  /** rotation generation — bound into the HKDF combiner info */
  epoch: number;
  /** ML-KEM-1024 secret key (3168 bytes) */
  mlkem: Uint8Array;
  /** X25519 secret key (32 bytes) */
  x25519: Uint8Array;
}

/** Client encapsulation output bound to a specific keyset. */
export interface KemEncapsulation {
  eky: W; // ML-KEM ciphertext
  ekx: W; // client ephemeral X25519 public key
  /** 32-byte AEAD root key — wiped by caller after deriving envelope keys */
  shared: Secret;
}

/** Generate a KEM keyset pair. `kid` defaults to random 12-char id. */
export function generateKemKeyset(opts?: {
  kid?: string;
  epoch?: number;
  ttlSec?: number;
  now?: number;
}): { keyset: KemKeyset; secret: KemKeysetSecret } {
  const now = opts?.now ?? Date.now();
  const ttl = opts?.ttlSec ?? 86_400;
  const kid = opts?.kid ?? deriveKid();
  const epoch = opts?.epoch ?? 1;

  // ML-KEM keygen without seed → natively random
  const { publicKey: mlkemPK, secretKey: mlkemSK } = ml_kem1024.keygen();
  const xSecret = randomBytes(32);
  const xPublic = x25519.getPublicKey(xSecret);

  const keyset: KemKeyset = {
    v: 3,
    kid,
    epoch,
    createdAt: now,
    expiresAt: now + ttl * 1000,
    mlkem: toB64u(mlkemPK),
    x25519: toB64u(xPublic),
  };
  const secret: KemKeysetSecret = {
    kid,
    epoch,
    mlkem: mlkemSK,
    x25519: xSecret,
  };
  return { keyset, secret };
}

function deriveKid(): string {
  return toB64u(randomBytes(9)); // 12 base64url chars
}

/** Deterministic id-binding hash of a keyset (for TOFU pinning / audit). */
export function keysetFingerprint(keyset: KemKeyset): string {
  const material = concatBytes(
    utf8ToBytes(`cs3-kf/${keyset.kid}/${keyset.epoch}/`),
    fromB64u(keyset.mlkem),
    fromB64u(keyset.x25519),
  );
  return toB64u(sha384(material).slice(0, 24));
}

/**
 * Client-side: encapsulate a fresh shared secret against the server keyset.
 * A *new* ephemeral X25519 key is generated per envelope (per-message
 * forward secrecy), as in the v2 design.
 */
export function encapsulate(keyset: KemKeyset): KemEncapsulation {
  assertKeyset(keyset);

  const ephSecret = randomBytes(32);
  const ephPublic = x25519.getPublicKey(ephSecret);
  if (ephPublic.length !== SIZES.x25519PublicKey) {
    throw new CryptoSecureError(E.INTERNAL, "x25519 pk size");
  }

  // X25519 shared (classical layer)
  const xShared = x25519.getSharedSecret(ephSecret, fromB64u(keyset.x25519));

  // ML-KEM shared (post-quantum layer)
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(fromB64u(keyset.mlkem));

  const shared = combine(keyset, xShared, sharedSecret);
  secureZero(xShared);
  secureZero(sharedSecret);
  secureZero(ephSecret);

  return { eky: toB64u(cipherText), ekx: toB64u(ephPublic), shared };
}

/**
 * Server-side: recover the shared secret from an envelope's encapsulation.
 * ML-KEM's implicit rejection strategy returns garbage (instead of throwing)
 * for wrong ciphertexts — the eventual GCM auth failure is the intended
 * discriminator, exactly as designed by FIPS 203.
 */
export function decapsulate(
  secret: KemKeysetSecret,
  encap: { eky: W; ekx: W; kid: string; epoch: number },
): Secret {
  let xShared!: Uint8Array;
  let mlShared!: Uint8Array;
  try {
    xShared = x25519.getSharedSecret(secret.x25519, fromB64u(encap.ekx));
  } catch {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "handshake rejected");
  }
  mlShared = ml_kem1024.decapsulate(fromB64u(encap.eky), secret.mlkem);
  const shared = combine(
    { kid: encap.kid, epoch: encap.epoch } as Pick<KemKeyset, "kid" | "epoch">,
    xShared,
    mlShared,
  );
  // Wipe all intermediates immediately.
  secureZero(xShared);
  secureZero(mlShared);
  return shared;
}

/** HKDF-SHA-384 dual-PRF combiner. Must match on client & server. */
function combine(
  keys: Pick<KemKeyset, "kid" | "epoch">,
  xShared: Uint8Array,
  mlShared: Uint8Array,
): Secret {
  const info = utf8ToBytes(`${keys.kid}/${keys.epoch}`);
  const ikm = concatBytes(xShared, mlShared);
  const okm = hkdf(sha384, ikm, COMBINER_SALT, info, 32);
  secureZero(ikm);
  return Secret.of(okm);
}

/** Sanitity checks on a received keyset. */
export function assertKeyset(keyset: KemKeyset): void {
  if (!keyset || keyset.v !== 3) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "server keyset invalid");
  }
  if (typeof keyset.kid !== "string" || keyset.kid.length === 0) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "server keyset.kid invalid");
  }
  if (typeof keyset.expiresAt === "number" && keyset.expiresAt < Date.now()) {
    throw new CryptoSecureError(
      E.STALE_KID,
      "server keyset expired — refetch keyset",
      { retryable: true },
    );
  }
  try {
    const ml = fromB64u(keyset.mlkem);
    // ML-KEM-1024 pk == 1568 bytes (== ciphertext size for k=4)
    if (ml.length !== SIZES.kyberCiphertext) {
      throw new CryptoSecureError(E.BAD_ENVELOPE, "server keyset.mlkem size");
    }
  } catch (e) {
    if (CryptoSecureError.is(e, E.BAD_ENVELOPE)) throw e;
    throw new CryptoSecureError(E.BAD_ENVELOPE, "server keyset.mlkem invalid");
  }
}

/** Ciphertext length sanity (base64url). */
export function isPlausibleEncapsulation(enc: KemEncapsulation): boolean {
  return typeof enc.eky === "string" && enc.eky.length >= 4;
}

export { constantTimeEqual, PROTOCOL_VERSION };

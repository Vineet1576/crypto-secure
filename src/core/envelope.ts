/**
 * crypto-secure v3 — envelope orchestration.
 *
 * The single high-level surface framework middleware and clients call:
 *
 *   encryptV3Envelope(payload, …) → V3Envelope
 *   decryptV3Envelope(envelope, …) → { payload }
 *
 * Security order of operations (decrypt side, each step a hard stop):
 *   1. structural validation of the envelope fields
 *   2. keyset/secret resolution (kid) — E_STALE_KID for rotation
 *   3. replay check (sid/cn) — E_REPLAY, BEFORE any heavy crypto
 *   4. decapsulate hybrid KEM → HKDF shared root
 *   5. GCM open with mandatory AAD (kid/sid/cn/ctx) — E_AUTH on tamper
 *   6. unpad → decompress (size-limited) → JSON parse
 *
 * All root keys are `Secret`-wrapped and wiped before this function returns.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";

import { E, CryptoSecureError } from "./errors";
import { fromB64u, toB64u, utf8ToBytes, bytesToUtf8, constantTimeEqual, concatBytes } from "./encoding";
import { Secret, randomBytes, secureZero } from "./memory";

import {
  DEFAULT_MAX_PAYLOAD_BYTES,
  SIZES,
  PROTOCOL_VERSION,
  type V3Envelope,
  type V3Meta,
  buildAAD,
  parseV3Envelope,
} from "./protocol";
import {
  encapsulate,
  decapsulate,
  type KemKeyset,
  type KemKeysetSecret,
} from "./kem/hybrid-kem";
import {
  processPlaintext,
  restorePlaintext,
  type CompressionMode,
} from "./compression";
import { assertFreshReplay, type ReplayStore, type AsyncReplayStore } from "./replay";
import { defaultAead } from "./aead-node";
import type { AEAD } from "./aead";

const ENVELOPE_SALT = utf8ToBytes("crypto-secure-v3/envelope-enc/v1");

export interface EncryptEnvelopeOptions {
  /** Server KEM keyset — from KeyProvider.getKemKeyset(). */
  keyset: KemKeyset;
  /** Mandatory session id from the issued session token. */
  sid: string;
  /**
   * Strictly monotonic per-session counter. The caller (client KeyManager)
   * owns incrementing it; reusing (sid, cn) → server replay rejection.
   */
  cn: number;
  /** Optional extra context bound into AAD (route hash, tenant id, …). */
  ctx?: string;
  compressionMode?: CompressionMode;
  maxPadBytes?: number;
  maxPayloadBytes?: number;
  aead?: AEAD;
  /** Optional key commitment (adds km field; verified if present). */
  keyCommitment?: boolean;
}

export interface DecryptEnvelopeOptions {
  /** Server secret material matching the envelope's kid (KeyProvider.getKemSecret). */
  secret: KemKeysetSecret;
  /** Replay store — MemoryReplayStore (strict) or StatelessReplayStore (lenient). */
  replayStore: ReplayStore;
  /** Must match the ctx bound at encryption time (route hash, …). */
  ctx?: string;
  maxPayloadBytes?: number;
  aead?: AEAD;
  /** Verify key commitment if present. */
  requireKeyCommitment?: boolean;
}

/** AES-256-GCM envelope key from the KEM root (HKDF domain-separated). */
function envelopeKey(root: Secret): Uint8Array {
  return hkdf(sha384, root.reveal(), ENVELOPE_SALT, utf8ToBytes("aes-256-gcm/enc"), 32);
}

export async function encryptV3Envelope(
  payload: unknown,
  opts: EncryptEnvelopeOptions,
): Promise<V3Envelope> {
  if (typeof opts.sid !== "string" || opts.sid.length === 0) {
    throw new CryptoSecureError(E.BAD_SESSION, "encrypt requires a session sid");
  }
  if (!Number.isSafeInteger(opts.cn) || opts.cn <= 0) {
    throw new CryptoSecureError(E.REPLAY, "encrypt requires a monotonic counter cn");
  }
  const meta: V3Meta = { sid: opts.sid, cn: opts.cn };
  const aead = opts.aead ?? defaultAead;

  // 1. Encapsulate FIRST — its outputs (eky/ekx) go on the wire envelope.
  const hand = encapsulate(opts.keyset);
  try {
    // 2. plaintext → policy engine (compress only when safe) + length mask
    const processed = processPlaintext(payload, {
      mode: opts.compressionMode ?? "auto",
      maxPadBytes: opts.maxPadBytes,
      maxPayloadBytes: opts.maxPayloadBytes,
    });
    try {
      // 3. root → envelope key (HKDF domain separation)
      const key = envelopeKey(hand.shared);
      try {
        // 4. seal with mandatory replay AAD
        const iv = new Uint8Array(SIZES.iv);
        crypto.getRandomValues(iv);
        const aad = buildAAD(meta, opts.keyset.kid, opts.ctx);
        let sealed: { ct: Uint8Array; tag: Uint8Array };
        let km: string | undefined;
        try {
          sealed = await aead.seal({ key, iv, plaintext: processed.body, aad });
          if (opts.keyCommitment) {
            km = toB64u(sha256(concatBytes(key, aad, iv, sealed.tag, sealed.ct)));
          }
        } finally {
          secureZero(aad);
        }
        return {
          v: PROTOCOL_VERSION,
          kid: opts.keyset.kid,
          eky: hand.eky,
          ekx: hand.ekx,
          iv: toB64u(iv),
          ct: toB64u(sealed.ct),
          t: toB64u(sealed.tag),
          cd: processed.codec,
          pl: processed.padLen,
          meta,
          ...(km ? { km } : {}),
        };
      } finally {
        secureZero(key);
        // processed.body holds plaintext leftovers — scrub.
        secureZero(processed.body);
      }
    } finally {
      // nothing extra — compression output handled above
    }
  } finally {
    hand.shared.dispose();
  }
}

export async function decryptV3Envelope(
  raw: unknown,
  opts: DecryptEnvelopeOptions,
): Promise<unknown> {
  // 1. structural validation (throws E_BAD_ENVELOPE / E_LIMIT)
  const env = parseV3Envelope(raw);
  if (env.kid !== opts.secret.kid) {
    throw new CryptoSecureError(
      E.STALE_KID,
      "envelope references another keyset",
      { retryable: true },
    );
  }
  const aead = opts.aead ?? defaultAead;
  const aad = buildAAD(env.meta, env.kid, opts.ctx);

  try {
    // 3. replay check BEFORE any decapsulation work
    await assertFreshReplay(env.meta, opts.replayStore);

    // 4. hybrid decapsulation → root → envelope key
    const root = decapsulate(opts.secret, {
      eky: env.eky,
      ekx: env.ekx,
      kid: env.kid,
      epoch: opts.secret.epoch,
    });
    try {
      const key = envelopeKey(root);
      try {
        const iv = fromB64u(env.iv);
        const tag = fromB64u(env.t);
        const ct = fromB64u(env.ct);
        if (iv.length !== SIZES.iv || tag.length !== SIZES.tag) {
          throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope iv/tag size");
        }

        // 5. GCM open — E_AUTH on any tamper (AAD, tag, ct, key all covered)
        // Optional key commitment check (defense-in-depth)
        if (env.km) {
          const expected = sha256(concatBytes(key, aad, iv, tag, ct));
          const got = fromB64u(env.km);
          if (!constantTimeEqual(expected, got)) {
            throw new CryptoSecureError(E.AUTH, "key commitment mismatch");
          }
        } else if (opts.requireKeyCommitment) {
          throw new CryptoSecureError(E.BAD_ENVELOPE, "missing key commitment");
        }
        let body!: Uint8Array;
        try {
          body = await aead.open({ key, iv, ct, tag, aad });
        } catch (e) {
          if (CryptoSecureError.is(e, E.AUTH)) throw e;
          throw new CryptoSecureError(E.AUTH, "cipher authentication failed");
        }
        try {
          // 6. unpad → decompress (size-limited) → JSON parse
          const inner = restorePlaintext(body, env.cd, env.pl, opts.maxPayloadBytes);
          try {
            let text: string;
            try {
              text = bytesToUtf8(inner);
            } catch {
              throw new CryptoSecureError(E.BAD_ENVELOPE, "plaintext not utf-8");
            }
            try {
              return JSON.parse(text) as unknown;
            } catch {
              throw new CryptoSecureError(E.BAD_ENVELOPE, "plaintext not json");
            }
          } finally {
            secureZero(inner);
          }
        } finally {
          secureZero(body);
        }
      } finally {
        secureZero(key);
      }
    } finally {
      root.dispose();
    }
  } catch (e) {
    // Normalize provider/KEM-layer errors into wire-level codes.
    if (e instanceof CryptoSecureError) throw e;
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope rejected");
  } finally {
    secureZero(aad);
  }
}

/**
 * Decrypt using an externally-obtained root secret (KMS-provided decapsulate
 * result). Keeps the envelope layer independent of how the root was derived.
 */
export async function decryptV3EnvelopeWithRoot(
  raw: unknown,
  opts: Omit<DecryptEnvelopeOptions, "secret">,
  deriveRoot: () => Promise<Secret> | Secret,
): Promise<unknown> {
  const env = parseV3Envelope(raw);
  const aead = opts.aead ?? defaultAead;
  const aad = buildAAD(env.meta, env.kid, opts.ctx);
  try {
    await assertFreshReplay(env.meta, opts.replayStore);
    const rootOrPromise = deriveRoot();
    const root = rootOrPromise instanceof Promise ? await rootOrPromise : rootOrPromise;
    try {
      const key = envelopeKey(root);
      try {
        const iv = fromB64u(env.iv);
        const tag = fromB64u(env.t);
        const ct = fromB64u(env.ct);
        if (iv.length !== SIZES.iv || tag.length !== SIZES.tag) {
          throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope iv/tag size");
        }
        let body!: Uint8Array;
        try {
          body = await aead.open({ key, iv, ct, tag, aad });
        } catch (e) {
          if (CryptoSecureError.is(e, E.AUTH)) throw e;
          throw new CryptoSecureError(E.AUTH, "cipher authentication failed");
        }
        try {
          const inner = restorePlaintext(body, env.cd, env.pl, opts.maxPayloadBytes);
          try {
            const text = bytesToUtf8(inner);
            try {
              return JSON.parse(text) as unknown;
            } catch {
              throw new CryptoSecureError(E.BAD_ENVELOPE, "plaintext not json");
            }
          } finally {
            secureZero(inner);
          }
        } finally {
          secureZero(body);
        }
      } finally {
        secureZero(key);
      }
    } finally {
      root.dispose();
    }
  } catch (e) {
    if (e instanceof CryptoSecureError) throw e;
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope rejected");
  } finally {
    secureZero(aad);
  }
}

/** Validate session token binding constraints — used by middleware. */
export function checkSessionBinding(
  meta: V3Meta,
  expectedSid: string,
): void {
  if (meta.sid !== expectedSid) {
    throw new CryptoSecureError(E.REPLAY, "envelope sid does not match session");
  }
}

/**
 * crypto-secure v3 — browser client crypto backend.
 *
 * Pure-JS crypto (`@noble/*`) runs unmodified in the browser, so the client
 * reuses the same hybrid-KEM primitives for ITS OWN keyset (needed to
 * decrypt server responses). gzip uses CompressionStream; the envelope
 * orchestration mirrors the Node core but with async compression.
 *
 * Web Crypto API + @noble only — no Node APIs anywhere in this file.
 */
import { E, CryptoSecureError } from "../core/errors";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { utf8ToBytes, bytesToUtf8, toB64u, fromB64u } from "../core/encoding";
import { randomBytes, secureZero } from "../core/memory";
import {
  SIZES,
  PROTOCOL_VERSION,
  type V3Envelope,
  type V3Meta,
  buildAAD,
} from "../core/protocol";
import {
  encapsulate,
  decapsulate,
  generateKemKeyset,
  type KemKeyset,
  type KemKeysetSecret,
} from "../core/kem/hybrid-kem";
import {
  DEFAULT_MAX_PAYLOAD_BYTES,
  payloadHasSecrets,
  entropy,
  choosePadLen,
  autoCompressionEligible,
  shouldTryCompression,
  MIN_SAVING_RATIO,
  HIGH_ENTROPY_HARD_STOP,
  type CompressionMode,
} from "../core/compression-policy";
import { defaultWebCryptoAead } from "../core/aead-webcrypto";

const ENVELOPE_SALT = utf8ToBytes("crypto-secure-v3/envelope-enc/v1");

/** Client-side KEM keypair (own keyset used for server→client direction). */
export interface ClientKemKeys {
  /** Public — sent to the server during the handshake. */
  keyset: KemKeyset;
  /** Private — decapsulation secret for server responses. */
  secret: KemKeysetSecret;
  /** Explicit wipe for page teardown. */
  dispose: () => void;
}

/** Generate a client-side KEM keypair (kid prefixed `c-`). */
export function generateClientKemKeys(opts?: {
  ttlSec?: number;
  now?: number;
}): ClientKemKeys {
  const { keyset, secret } = generateKemKeyset({
    kid: `c-${toB64u(randomBytes(6))}`,
    ttlSec: opts?.ttlSec ?? 86_400,
    now: opts?.now,
  });
  return {
    keyset,
    secret,
    dispose: () => {
      secureZero(secret.mlkem);
      secureZero(secret.x25519);
    },
  };
}

// ─── gzip via CompressionStream ─────────────────────────────────────────────

async function gzipCompress(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([bytes as BlobPart])
    .stream()
    .pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function gzipDecompress(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([bytes as BlobPart])
    .stream()
    .pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export interface BrowserProcessResult {
  body: Uint8Array;
  codec: "identity" | "gzip";
  padLen: number;
}

/** Browser equivalent of the Node processPlaintext (async gzip). */
export async function processPlaintextBrowser(
  payload: unknown,
  opts?: { mode?: CompressionMode; maxPadBytes?: number; maxPayloadBytes?: number },
): Promise<BrowserProcessResult> {
  const mode = opts?.mode ?? "auto";
  const maxPad = opts?.maxPadBytes ?? 200;
  const maxPayload = opts?.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
  let bytes: Uint8Array;
  try {
    bytes = utf8ToBytes(JSON.stringify(payload));
  } catch {
    throw new CryptoSecureError(E.ENCODE, "payload not serializable");
  }
  if (bytes.length > maxPayload) {
    throw new CryptoSecureError(E.LIMIT, "payload exceeds limit");
  }
  let body = bytes;
  let codec: BrowserProcessResult["codec"] = "identity";
  if (autoCompressionEligible(mode, bytes.length)) {
    const blocked =
      mode === "auto" &&
      (payloadHasSecrets(payload) || entropy(bytes) > HIGH_ENTROPY_HARD_STOP);
    if (shouldTryCompression(mode) && !blocked) {
      const gz = await gzipCompress(bytes);
      if (gz.length <= bytes.length * MIN_SAVING_RATIO) {
        body = gz;
        codec = "gzip";
      }
    }
  }
  const padLen = choosePadLen(maxPad);
  const final = new Uint8Array(body.length + padLen);
  final.set(body, 0);
  if (padLen > 0) final.set(randomBytes(padLen), body.length);
  return { body: final, codec, padLen };
}

export async function restorePlaintextBrowser(
  body: Uint8Array,
  codec: "identity" | "gzip",
  padLen: number,
  maxPayloadBytes?: number,
): Promise<Uint8Array> {
  const payloadLen = body.length - padLen;
  if (payloadLen < 0) throw new CryptoSecureError(E.BAD_ENVELOPE, "padding length mismatch");
  const compressed = body.subarray(0, payloadLen);
  const max = maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;
  if (compressed.length > max) throw new CryptoSecureError(E.LIMIT, "payload exceeds limit");
  try {
    if (codec === "gzip") {
      const out = await gzipDecompress(compressed);
      if (out.length > max) throw new CryptoSecureError(E.LIMIT, "payload exceeds limit");
      return out;
    }
    return new Uint8Array(compressed);
  } catch (e) {
    if (CryptoSecureError.is(e, E.LIMIT)) throw e;
    throw new CryptoSecureError(E.LIMIT, "decompression failed");
  }
}

function envelopeKey(root: Uint8Array): Uint8Array {
  return hkdf(sha384, root, ENVELOPE_SALT, utf8ToBytes("aes-256-gcm/enc"), 32);
}

// ─── Envelope ops (browser) ─────────────────────────────────────────────────

export interface BrowserEncryptOptions {
  /** Server KEM keyset (from KeyManager). */
  keyset: KemKeyset;
  sid: string;
  cn: number;
  ctx?: string;
  compressionMode?: CompressionMode;
  maxPadBytes?: number;
  maxPayloadBytes?: number;
}

/** Client → server envelope. Mirrors core semantics with async gzip. */
export async function encryptV3EnvelopeBrowser(
  payload: unknown,
  opts: BrowserEncryptOptions,
): Promise<V3Envelope> {
  if (typeof opts.sid !== "string" || opts.sid.length === 0) {
    throw new CryptoSecureError(E.BAD_SESSION, "encrypt requires a session sid");
  }
  if (!Number.isSafeInteger(opts.cn) || opts.cn <= 0) {
    throw new CryptoSecureError(E.REPLAY, "encrypt requires a monotonic counter cn");
  }
  const meta: V3Meta = { sid: opts.sid, cn: opts.cn };

  const hand = encapsulate(opts.keyset);
  try {
    const processed = await processPlaintextBrowser(payload, {
      mode: opts.compressionMode ?? "auto",
      maxPadBytes: opts.maxPadBytes,
      maxPayloadBytes: opts.maxPayloadBytes,
    });
    try {
      const key = envelopeKey(hand.shared.reveal());
      try {
        const iv = new Uint8Array(SIZES.iv);
        crypto.getRandomValues(iv);
        const aad = buildAAD(meta, opts.keyset.kid, opts.ctx);
        let sealed: { ct: Uint8Array; tag: Uint8Array };
        try {
          sealed = await defaultWebCryptoAead.seal({
            key,
            iv,
            plaintext: processed.body,
            aad,
          });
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
        };
      } finally {
        secureZero(key);
        secureZero(processed.body);
      }
    } finally {
      /* compression handled above */
    }
  } finally {
    hand.shared.dispose();
  }
}

export interface BrowserDecryptOptions {
  /** Client's OWN KEM secret (from the handshake/local keypair). */
  secret: KemKeysetSecret;
  ctx?: string;
  maxPayloadBytes?: number;
}

/** Server → client envelope. (No client-side replay store yet — Phase 2.3.) */
export async function decryptV3EnvelopeBrowser(
  raw: unknown,
  opts: BrowserDecryptOptions,
): Promise<unknown> {
  if (
    typeof raw !== "object" ||
    raw === null ||
    (raw as { v?: unknown }).v !== PROTOCOL_VERSION
  ) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope is not v3");
  }
  const env = raw as V3Envelope;
  const aad = buildAAD(env.meta, env.kid, opts.ctx);

  let root!: Uint8Array;
  let key!: Uint8Array;
  try {
    root = decapsulate(opts.secret, {
      eky: env.eky,
      ekx: env.ekx,
      kid: env.kid,
      epoch: opts.secret.epoch,
    }).reveal();
    key = envelopeKey(root);
    const iv = fromB64u(env.iv);
    const tag = fromB64u(env.t);
    const ct = fromB64u(env.ct);
    if (iv.length !== SIZES.iv || tag.length !== SIZES.tag) {
      throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope iv/tag size");
    }
    let body: Uint8Array;
    try {
      body = await defaultWebCryptoAead.open({ key, iv, ct, tag, aad });
    } catch (e) {
      if (CryptoSecureError.is(e, E.AUTH)) throw e;
      throw new CryptoSecureError(E.AUTH, "cipher authentication failed");
    }
    try {
      const inner = await restorePlaintextBrowser(
        body,
        env.cd,
        env.pl,
        opts.maxPayloadBytes,
      );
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
  } catch (e) {
    if (e instanceof CryptoSecureError) throw e;
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope rejected");
  } finally {
    if (key) secureZero(key);
    if (root) secureZero(root);
    secureZero(aad);
  }
}

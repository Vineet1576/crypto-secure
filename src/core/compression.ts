/**
 * crypto-secure v3 — compression & length-masking policy (Node impl).
 *
 * Compression is a side channel (CRIME/BREACH). v3 rules:
 *   - "never"    — no compression
 *   - "auto"     (default) — only payloads ≥1KB, without secret-named fields,
 *     compressing to ≤75% of size
 *   - "always"   — opt-in
 * A cryptographically random padding block (0..200 bytes default) is always
 * appended post-compression so ciphertext length is never a precise function
 * of plaintext structure.
 */
import * as zlib from "node:zlib";
import { E, CryptoSecureError } from "./errors";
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
} from "./compression-policy";
import { randomBytes } from "./memory";

export {
  payloadHasSecrets,
  entropy,
  type CompressionMode,
} from "./compression-policy";

export interface ProcessedPlaintext {
  body: Uint8Array;
  codec: "identity" | "gzip";
  padLen: number;
}

export function processPlaintext(
  payload: unknown,
  opts?: {
    mode?: CompressionMode;
    maxPadBytes?: number;
    maxPayloadBytes?: number;
  },
): ProcessedPlaintext {
  const mode = opts?.mode ?? "auto";
  const maxPad = opts?.maxPadBytes ?? 200;
  const maxPayload = opts?.maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;

  let bytes: Uint8Array;
  try {
    bytes = new TextEncoder().encode(JSON.stringify(payload));
  } catch {
    throw new CryptoSecureError(E.ENCODE, "payload not serializable");
  }
  if (bytes.length > maxPayload) {
    throw new CryptoSecureError(E.LIMIT, "payload exceeds limit");
  }

  let body = bytes;
  let codec: ProcessedPlaintext["codec"] = "identity";
  if (autoCompressionEligible(mode, bytes.length)) {
    const wouldLeak = mode === "auto" && payloadHasSecrets(payload);
    const tooRandom = mode === "auto" && entropy(bytes) > HIGH_ENTROPY_HARD_STOP;
    if (shouldTryCompression(mode) && !wouldLeak && !tooRandom) {
      const gz = zlib.gzipSync(Buffer.from(bytes), { level: 6 });
      // Benefit check: low-savings compression leaks length structure for no win.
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

/** Restore plaintext from codec+padding envelope fields. */
export function restorePlaintext(
  body: Uint8Array,
  codec: "identity" | "gzip",
  padLen: number,
  maxPayloadBytes?: number,
): Uint8Array {
  const payloadLen = body.length - padLen;
  if (payloadLen < 0) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "padding length mismatch");
  }
  const compressed = body.subarray(0, payloadLen);
  const max = maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;

  if (codec === "gzip") {
    try {
      const out = zlib.gunzipSync(Buffer.from(compressed), { maxOutputLength: max });
      const copy = new Uint8Array(out.length);
      copy.set(out);
      return copy;
    } catch {
      throw new CryptoSecureError(E.LIMIT, "decompression failed or exceeded limit");
    }
  }
  if (compressed.length > max) {
    throw new CryptoSecureError(E.LIMIT, "payload exceeds limit");
  }
  const out = new Uint8Array(compressed.length);
  out.set(compressed);
  return out;
}

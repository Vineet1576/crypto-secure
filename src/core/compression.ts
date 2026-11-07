/**
 * crypto-secure v3 — compression & length-masking policy.
 *
 * Compression is a side channel (CRIME/BREACH): attacker-controlled or
 * secret-bearing plaintext + compression + observable length = oracle.
 * v3 policy:
 *   - "never"    — no compression at all
 *   - "auto"     (default) — compress only when the payload is big enough
 *     to benefit AND shows no secret-bearing key names AND isn't high
 *     entropy (which gzip can't shrink anyway)
 *   - "always"   — opt-in for known-safe payload shapes
 *
 * A cryptographically random padding block (0..200 bytes default) is always
 * appended post-compression, so the final ciphertext length is never a
 * precise function of the compressed length.
 */
import * as zlib from "node:zlib";
import { E, CryptoSecureError } from "./errors";
import { DEFAULT_MAX_PAYLOAD_BYTES } from "./protocol";
import { randomBytes } from "./memory";

export type CompressionMode = "never" | "auto" | "always";

export interface ProcessedPlaintext {
  body: Uint8Array;
  codec: "identity" | "gzip";
  padLen: number;
}

const MIN_COMPRESS_SIZE = 1024;
/** Compress only when gzip saves at least this fraction of the payload. */
const MIN_SAVING_RATIO = 0.75;
/** Byte-entropy hard stop (raw bytes, e.g. base64 of random data is ~6.0). */
const HIGH_ENTROPY_HARD_STOP = 7.9;

/** Keys that mark a payload as containing secrets → compression disabled. */
const SECRET_KEY_RE =
  /pass|pwd|secret|token|credential|auth|rollback|salt|seed|apikey|api_key|secretkey|privatekey/i;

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
  } catch (e) {
    throw new CryptoSecureError(E.ENCODE, "payload not serializable");
  }
  if (bytes.length > maxPayload) {
    throw new CryptoSecureError(E.LIMIT, "payload exceeds limit");
  }

  let body = bytes;
  let codec: ProcessedPlaintext["codec"] = "identity";
  if (compressAllowed(mode, payload, bytes)) {
    const gz = zlib.gzipSync(wrap(bytes), { level: 6 });
    // Benefit check: only keep gzip when it materially shrinks the body.
    // Low-savings compression (base64 blobs, near-random data) leaks length
    // structure for no win → keep identity.
    if (gz.length <= bytes.length * MIN_SAVING_RATIO) {
      body = gz;
      codec = "gzip";
    }
  }

  // Length masking: random-length block appended AFTER compression so it
  // does not reduce compression efficiency surprises for attacker models
  // that statistically learn plaintext structure from output size.
  const padLen = maxPad > 0 ? (new DataView(randomBytes(4).buffer).getUint32(0) % (maxPad + 1)) : 0;
  const final = new Uint8Array(body.length + padLen);
  final.set(body, 0);
  if (padLen > 0) final.set(randomBytes(padLen), body.length);

  return { body: final, codec, padLen };
}

function compressAllowed(
  mode: CompressionMode,
  payload: unknown,
  bytes: Uint8Array,
): boolean {
  if (mode === "never") return false;
  if (mode === "always") return true;
  if (bytes.length < MIN_COMPRESS_SIZE) return false;
  if (payloadHasSecrets(payload)) return false;
  if (entropy(bytes) > HIGH_ENTROPY_HARD_STOP) return false;
  return true;
}

/** Shallow walk of a JSON-able payload, top ≤ 3 levels deep. */
export function payloadHasSecrets(payload: unknown): boolean {
  if (typeof payload !== "object" || payload === null) return false;
  const seen = (obj: unknown, depth: number): boolean => {
    if (depth > 3) return false;
    if (Array.isArray(obj)) {
      for (const v of obj) {
        if (seen(v, depth + 1)) return true;
      }
      return false;
    }
    if (typeof obj === "object" && obj !== null) {
      for (const key of Object.keys(obj as Record<string, unknown>)) {
        if (SECRET_KEY_RE.test(key)) return true;
        if (seen((obj as Record<string, unknown>)[key], depth + 1)) return true;
      }
    }
    return false;
  };
  return seen(payload, 1);
}

/** Shannon entropy over up to a 64 KiB sample. */
export function entropy(bytes: Uint8Array): number {
  const sample = bytes.length > 65536 ? bytes.subarray(0, 65536) : bytes;
  if (sample.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if (b !== undefined) freq[b] = (freq[b] ?? 0) + 1;
  }
  let H = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] === 0) continue;
    const p = freq[i]! / sample.length;
    H -= p * Math.log2(p);
  }
  return H;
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
    throw new CryptoSecureError(E.BAD_ENVELOPE, "padding length mismatch", );
  }
  const compressed = body.subarray(0, payloadLen);
  const max = maxPayloadBytes ?? DEFAULT_MAX_PAYLOAD_BYTES;

  let plaintext: Buffer;
  if (codec === "gzip") {
    try {
      plaintext = zlib.gunzipSync(Buffer.from(compressed), { maxOutputLength: max });
    } catch {
      throw new CryptoSecureError(E.LIMIT, "decompression failed or exceeded limit");
    }
  } else {
    if (compressed.length > max) {
      throw new CryptoSecureError(E.LIMIT, "payload exceeds limit");
    }
    plaintext = Buffer.from(compressed);
  }
  const out = new Uint8Array(plaintext.length);
  out.set(plaintext);
  return out;
}

function wrap(b: Uint8Array): Buffer {
  return Buffer.from(b);
}

export { randomBytes };

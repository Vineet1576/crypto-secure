/**
 * crypto-secure v3 — platform-neutral compression policy.
 *
 * Only the POLICY (decide/measure/pad) lives here so both the Node bundle
 * (zlib impl) and the browser bundle (CompressionStream impl) can share it.
 */

export type CompressionMode = "never" | "auto" | "always";

export const MIN_COMPRESS_SIZE = 1024;
/** Compress only when gzip saves at least this fraction of the payload. */
export const MIN_SAVING_RATIO = 0.75;
/** Byte-entropy hard stop (near-random payloads). */
export const HIGH_ENTROPY_HARD_STOP = 7.9;
/** Default global payload cap. */
export const DEFAULT_MAX_PAYLOAD_BYTES = 10 * 1024 * 1024;

/** Keys that mark a payload as containing secrets → compression disabled. */
const SECRET_KEY_RE =
  /pass|pwd|secret|token|credential|auth|salt|seed|apikey|api_key|secretkey|privatekey/i;

export function shouldTryCompression(mode: CompressionMode): boolean {
  return mode === "auto" || mode === "always";
}

export function autoCompressionEligible(mode: CompressionMode, length: number): boolean {
  if (mode === "never") return false;
  if (mode === "always") return true;
  if (length < MIN_COMPRESS_SIZE) return false;
  return true;
}

/** Shallow walk of a JSON-able payload, top ≤ 3 levels deep. */
export function payloadHasSecrets(payload: unknown): boolean {
  if (typeof payload !== "object" || payload === null) return false;
  const seen = (obj: unknown, depth: number): boolean => {
    if (depth > 3) return false;
    if (Array.isArray(obj)) {
      for (const v of obj) if (seen(v, depth + 1)) return true;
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
    const f = freq[i] ?? 0;
    if (f === 0) continue;
    const p = f / sample.length;
    H -= p * Math.log2(p);
  }
  return H;
}

/** Uniform-random padding length in [0, maxPad]. (Modulo bias here is
 * harmless: it is length masking, not key material.) */
export function choosePadLen(maxPad: number): number {
  if (maxPad <= 0) return 0;
  const n = randomUint32();
  return n % (maxPad + 1);
}

function randomUint32(): number {
  const b = new Uint8Array(4);
  crypto.getRandomValues(b);
  return new DataView(b.buffer).getUint32(0);
}

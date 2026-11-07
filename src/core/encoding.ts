/**
 * crypto-secure v3 — portable byte encoding helpers.
 *
 * Deliberately free of `Buffer` so the same code compiles for Node,
 * Deno, Bun and the browser bundle.
 */

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function utf8ToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

/** UTF-8 decode of arbitrary bytes; throws on invalid sequences. */
export function bytesToUtf8(b: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(b);
}

const B64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_LOOKUP = new Int8Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i++) {
  B64_LOOKUP[B64_ALPHABET.charCodeAt(i)] = i;
}

const B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_STD_LOOKUP = new Int8Array(128).fill(-1);
for (let i = 0; i < B64_STD.length; i++) {
  B64_STD_LOOKUP[B64_STD.charCodeAt(i)] = i;
}

/** RFC 4648 base64url, no padding (used for all v3 wire fields). */
export function toB64u(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    const byte = (bytes[i] ?? 0) & 0xff;
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += B64_ALPHABET.charAt((acc >>> bits) & 63);
    }
  }
  if (bits > 0) out += B64_ALPHABET.charAt((acc << (6 - bits)) & 63);
  return out;
}

/** Strict base64url decode: length % 4 may not be 1; invalid chars throw. */
export function fromB64u(s: string): Uint8Array {
  if (s.length % 4 === 1) throw new RangeError("invalid base64url length");
  let bits = 0;
  let acc = 0;
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const v = B64_LOOKUP[s.charCodeAt(i)] ?? -1;
    if (v < 0) throw new RangeError("invalid base64url character");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

/** Standard base64 (with padding) for non-wire uses. */
export function toB64(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += B64_STD[(acc >>> bits) & 63];
    }
  }
  if (bits === 4) out += "=";
  else if (bits === 2) out += "==";
  return out;
}

/** Standard base64 decode (accepts URL-safe alphabet too, padding optional). */
export function fromB64(s: string): Uint8Array {
  const clean = s.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  let bits = 0;
  let acc = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const v = B64_STD_LOOKUP[clean.charCodeAt(i)] ?? -1;
    if (v < 0) throw new RangeError("invalid base64 character");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

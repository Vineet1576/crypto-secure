/**
 * crypto-secure v3 — wire protocol definitions.
 *
 * The v3 envelope is a superset container of the hybrid KEM handshake
 * (ML-KEM-1024 ⊕ X25519) + AES-256-GCM payload + *mandatory* replay
 * metadata that is authenticated as GCM AAD.
 *
 * Design invariants:
 *  - Replay metadata (`meta`) is NOT optional. `sid` + `cn` bind every
 *    envelope cryptographically to a session token's context; the server
 *    MUST reject non-monotonic counters before decryption.
 *  - All binary wire fields use unpadded RFC 4648 base64url.
 */
import { E, CryptoSecureError } from "./errors";
import { concatBytes, utf8ToBytes, toB64u, fromB64u } from "./encoding";

export const PROTOCOL_VERSION = 3 as const;

/** Envelope field sizes (bytes). */
export const SIZES = {
  /** ML-KEM-1024 ciphertext */
  kyberCiphertext: 1568,
  /** X25519 ephemeral public key */
  x25519PublicKey: 32,
  /** GCM IV */
  iv: 12,
  /** GCM authentication tag */
  tag: 16,
  /** Envelope encryption key */
  encKey: 32,
} as const;

/** Default maximum decompressed plaintext per envelope (10 MiB). */
export const DEFAULT_MAX_PAYLOAD_BYTES = 10 * 1024 * 1024;
/** Default max ciphertext per envelope — mirrors payload cap with wire overhead. */
export const DEFAULT_MAX_CIPHER_BYTES = 11 * 1024 * 1024;
/** Random padding added post-compression to mask ciphertext length (bytes). */
export const DEFAULT_MAX_PAD_BYTES = 200;

/** Replay metadata — mandatory for every v3 envelope. */
export interface V3Meta {
  /** Session id (opaque, issued at handshake). */
  sid: string;
  /** Strictly monotonic per-session counter. */
  cn: number;
}

/** wire value type aliases */
export type W = string; // base64url

/** v3 wire envelope. */
export interface V3Envelope {
  /** protocol version discriminator */
  v: typeof PROTOCOL_VERSION;
  /** server keyset id used for the handshake */
  kid: string;
  /** ML-KEM-1024 ciphertext (encapsulated key) */
  eky: W;
  /** client's ephemeral X25519 public key */
  ekx: W;
  /** GCM IV */
  iv: W;
  /** ciphertext */
  ct: W;
  /** GCM tag */
  t: W;
  /** payload codec: identity or gzip */
  cd: "identity" | "gzip";
  /** post-compression padding length (bytes) */
  pl: number;
  /** mandatory replay/session metadata */
  meta: V3Meta;
  /** optional key commitment (SHA-256 over key+aad+iv+tag+ct), base64url */
  km?: W;
}

/** Canonical AAD bound into every v3 GCM operation.
 *
 * Layout (all big-endian, unambiguous, length-prefixed):
 *   magic(5) | u16 kidLen | kid | u16 sidLen | sid | u64 cn | u16 ctxLen | ctx
 */
export function buildAAD(meta: V3Meta, kid: string, ctx?: string): Uint8Array {
  const kidB = utf8ToBytes(kid);
  const sidB = utf8ToBytes(meta.sid);
  const ctxB = ctx !== undefined ? utf8ToBytes(ctx) : new Uint8Array(0);
  const primary = concatBytes(
    utf8ToBytes("CS3-a"),
    u16(kidB.length), kidB,
    u16(sidB.length), sidB,
    u64(meta.cn),
    u16(ctxB.length), ctxB,
  );
  return primary;
}

/** Validate wire meta fields before any use. */
export function parseMeta(raw: unknown): V3Meta {
  if (typeof raw !== "object" || raw === null) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope meta missing");
  }
  const m = raw as Record<string, unknown>;
  if (typeof m.sid !== "string" || m.sid.length === 0 || m.sid.length > 256) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope meta.sid invalid");
  }
  if (typeof m.cn !== "number" || !Number.isSafeInteger(m.cn) || m.cn <= 0) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope meta.cn invalid");
  }
  return { sid: m.sid as string, cn: m.cn as number };
}

/** Validate the full v3 envelope shape; narrow unknown → V3Envelope. */
export function parseV3Envelope(raw: unknown): V3Envelope {
  if (typeof raw !== "object" || raw === null) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope is not an object");
  }
  const e = raw as Record<string, unknown>;
  if (e.v !== PROTOCOL_VERSION) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope is not v3");
  }
  for (const field of ["kid", "eky", "ekx", "iv", "ct", "t"] as const) {
    if (typeof e[field] !== "string") {
      throw new CryptoSecureError(E.BAD_ENVELOPE, `envelope.${field} missing`);
    }
  }
  const meta = parseMeta(e.meta);
  if (typeof e.cd !== "string" || (e.cd !== "gzip" && e.cd !== "identity")) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope.cd invalid");
  }
  if (typeof e.pl !== "number" || !Number.isSafeInteger(e.pl) || e.pl < 0 || e.pl > 4096) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope.pl invalid");
  }
  if (e.km !== undefined && (typeof e.km !== "string" || e.km.length > 128)) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope.km invalid");
  }
  // size guards BEFORE base64 work (limits base64 decode cost)
  const maxLen = DEFAULT_MAX_CIPHER_BYTES;
  const cipherB64 = e.ct as string;
  if (cipherB64.length > Math.ceil((maxLen * 4) / 3)) {
    throw new CryptoSecureError(E.LIMIT, "envelope.ct exceeds limit");
  }
  let ct: Uint8Array;
  try {
    ct = fromB64u(cipherB64);
  } catch {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "envelope.ct not decodable");
  }
  if (ct.length > maxLen) {
    throw new CryptoSecureError(E.LIMIT, "envelope.ct exceeds limit");
  }
  return {
    v: PROTOCOL_VERSION,
    kid: e.kid as string,
    eky: e.eky as string,
    ekx: e.ekx as string,
    iv: e.iv as string,
    ct: cipherB64,
    t: e.t as string,
    cd: e.cd as "gzip" | "identity",
    pl: e.pl as number,
    meta,
    ...(typeof e.km === "string" ? { km: e.km as string } : {}),
  };
}

/** Serialize meta into the binary AAD (see buildAAD) for constant use. */
export function metaToAAD(meta: V3Meta, kid: string, ctx?: string): Uint8Array {
  return buildAAD(meta, kid, ctx);
}

function u16(n: number): Uint8Array {
  const b = new Uint8Array(2);
  b[1] = n & 0xff;
  b[0] = (n >> 8) & 0xff;
  return b;
}

function u64(n: number): Uint8Array {
  const b = new Uint8Array(8);
  let v = n;
  for (let i = 7; i >= 0; i--) {
    b[i] = v & 0xff;
    v = Math.floor(v / 256);
  }
  return b;
}

export { toB64u, fromB64u };

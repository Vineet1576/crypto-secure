/**
 * crypto-secure v3 — streaming envelope (plain bytes, chunked AEAD).
 *
 * Design: single handshake (KEM) establishes a root; chunk `i` is sealed
 * with IV = noncePrefix ‖ u64be(i). The first chunk carries a header
 * (kid, eky, ekx, sid, cnStart) so a single stream can follow a session.
 * Memory is O(chunkSize) — we never accumulate the full body.
 *
 * Wire body: a single JSON header line + binary chunks
 *   [4-byte BE header length][header JSON bytes][chunk_0][chunk_1]…
 * Each chunk = GCM ciphertext (≤ CHUNK_BYTES+pad) + 16-byte tag (tail).
 */
import { E, CryptoSecureError } from "./errors";
import { utf8ToBytes, fromB64u, toB64u, bytesToUtf8, concatBytes } from "./encoding";
import { Secret, randomBytes, secureZero } from "./memory";
import { SIZES, PROTOCOL_VERSION, buildAAD, type W } from "./protocol";
import {
  encapsulate,
  decapsulate,
  type KemKeyset,
  type KemKeysetSecret,
} from "./kem/hybrid-kem";
import { Aes256Gcm } from "./aead-node";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha384 } from "@noble/hashes/sha2.js";

const CHUNK_BYTES = 256 * 1024; // 256 KiB
const ENVELOPE_SALT = utf8ToBytes("crypto-secure-v3/stream-enc/v1");
const HEADER_MAGIC = utf8ToBytes("CS3S");

export interface StreamHeader {
  v: typeof PROTOCOL_VERSION;
  kid: string;
  eky: W;
  ekx: W;
  sid: string;
  cnStart: number;
  noncePrefix: W; // 4-byte base64url
  chunkSize: number;
}

function streamingKey(root: Secret): Uint8Array {
  return hkdf(sha384, root.reveal(), ENVELOPE_SALT, utf8ToBytes("stream-256-gcm"), 32);
}

function chunkIV(prefix: Uint8Array, i: number): Uint8Array {
  const iv = new Uint8Array(12);
  iv.set(prefix.subarray(0, 4), 0);
  const dv = new DataView(iv.buffer, 4, 8);
  dv.setBigUint64(0, BigInt(i));
  return iv;
}

function be32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

function readBE32(buf: Uint8Array, off: number): number {
  return new DataView(buf.buffer, buf.byteOffset + off, 4).getUint32(0);
}

/** Serialize the stream header to the wire prefix. */
export function encodeStreamPrefix(header: StreamHeader): Uint8Array {
  const payload = concatBytes(HEADER_MAGIC, utf8ToBytes(JSON.stringify(header)));
  return concatBytes(be32(payload.length), payload);
}

/** Parse the stream header from a prefixed buffer (returns header + payload offset). */
export function decodeStreamPrefix(buf: Uint8Array): { header: StreamHeader; offset: number } {
  if (buf.length < 4) throw new CryptoSecureError(E.BAD_ENVELOPE, "stream prefix too short");
  const payloadLen = readBE32(buf, 0);
  if (buf.length < 4 + payloadLen) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "stream prefix truncated");
  }
  const payload = buf.subarray(4, 4 + payloadLen);
  const magic = payload.subarray(0, HEADER_MAGIC.length);
  for (let i = 0; i < HEADER_MAGIC.length; i++) {
    if (magic[i] !== HEADER_MAGIC[i]) {
      throw new CryptoSecureError(E.BAD_ENVELOPE, "stream magic mismatch");
    }
  }
  let header: StreamHeader;
  try {
    header = JSON.parse(bytesToUtf8(payload.subarray(HEADER_MAGIC.length))) as StreamHeader;
  } catch {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "stream header invalid");
  }
  if (header.v !== PROTOCOL_VERSION) throw new CryptoSecureError(E.BAD_ENVELOPE, "stream version");
  if (header.chunkSize !== CHUNK_BYTES) {
    throw new CryptoSecureError(E.LIMIT, "stream chunk size unsupported");
  }
  return { header, offset: 4 + payloadLen };
}

export interface StreamEncryptResult {
  header: StreamHeader;
  /** Fuse the header-derived AAD with route ctx. */
  aad: Uint8Array;
  prefix: Uint8Array;
  /** Encrypt one chunk (i is 0-based). */
  encryptChunk: (i: number, chunk: Uint8Array) => Promise<Uint8Array>;
  dispose: () => void;
}

/** Begin a server-to-client streaming encryption. */
export function startStreamEncrypt(args: {
  keyset: KemKeyset;
  sid: string;
  cnStart: number;
  ctx?: string;
}): StreamEncryptResult {
  const hand = encapsulate(args.keyset);
  const noncePrefix = randomBytes(4);
  const header: StreamHeader = {
    v: PROTOCOL_VERSION,
    kid: args.keyset.kid,
    eky: hand.eky,
    ekx: hand.ekx,
    sid: args.sid,
    cnStart: args.cnStart,
    noncePrefix: toB64u(noncePrefix),
    chunkSize: CHUNK_BYTES,
  };
  const meta = { sid: args.sid, cn: args.cnStart };
  const aad = buildAAD(meta, args.keyset.kid, args.ctx);
  const aead = new Aes256Gcm();
  const prefix = encodeStreamPrefix(header);
  let disposed = false;
  return {
    header,
    aad,
    prefix,
    encryptChunk: async (i: number, chunk: Uint8Array) => {
      if (disposed) throw new CryptoSecureError(E.INTERNAL, "stream disposed");
      const key = streamingKey(hand.shared);
      try {
        const { ct, tag } = await aead.seal({
          key,
          iv: chunkIV(noncePrefix, i),
          plaintext: chunk,
          aad,
        });
        return concatBytes(ct, tag);
      } finally {
        secureZero(key);
      }
    },
    dispose: () => {
      if (!disposed) {
        hand.shared.dispose();
        secureZero(aad);
        disposed = true;
      }
    },
  };
}

/** Decrypt a single stream chunk. */
export async function decryptStreamChunk(args: {
  secret: KemKeysetSecret;
  header: StreamHeader;
  index: number;
  wireChunk: Uint8Array;
}): Promise<Uint8Array> {
  const root = decapsulate(args.secret, {
    eky: args.header.eky,
    ekx: args.header.ekx,
    kid: args.header.kid,
    epoch: args.secret.epoch,
  });
  try {
    const key = streamingKey(root);
    try {
      const noncePrefix = fromB64u(args.header.noncePrefix);
      if (args.wireChunk.length < 16) {
        throw new CryptoSecureError(E.BAD_ENVELOPE, "chunk too short");
      }
      const tag = args.wireChunk.slice(args.wireChunk.length - 16);
      const ct = args.wireChunk.slice(0, args.wireChunk.length - 16);
      const meta = { sid: args.header.sid, cn: args.header.cnStart };
      const aad = buildAAD(meta, args.header.kid);
      try {
        const aead = new Aes256Gcm();
        return await aead.open({ key, iv: chunkIV(noncePrefix, args.index), ct, tag, aad });
      } finally {
        secureZero(aad);
      }
    } finally {
      secureZero(key);
    }
  } finally {
    root.dispose();
  }
}

/** Maximum plaintext per chunk — exposed for adapter chunk sizing. */
export type { StreamHeader as StreamWireHeader };
export { CHUNK_BYTES, HEADER_MAGIC };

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
const MAX_STREAM_CHUNKS = 16_384; // 4 GiB max at 256KiB
const MAX_CHUNK_WIRE_BYTES = CHUNK_BYTES + 16 + 1024;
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
  if (typeof header.sid !== "string" || header.sid.length === 0 || header.sid.length > 256) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "stream sid invalid");
  }
  if (typeof header.cnStart !== "number" || !Number.isSafeInteger(header.cnStart) || header.cnStart <= 0) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "stream cnStart invalid");
  }
  if (typeof header.noncePrefix !== "string" || header.noncePrefix.length === 0) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "stream noncePrefix invalid");
  }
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
  encryptChunk: (i: number, chunk: Uint8Array, isFinal?: boolean) => Promise<Uint8Array>;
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
    encryptChunk: async (i: number, chunk: Uint8Array, isFinal = false) => {
      if (disposed) throw new CryptoSecureError(E.INTERNAL, "stream disposed");
      if (!Number.isSafeInteger(i) || i < 0 || i > MAX_STREAM_CHUNKS) throw new CryptoSecureError(E.LIMIT, "stream chunk index invalid");
      if (chunk.length > CHUNK_BYTES) throw new CryptoSecureError(E.LIMIT, "stream chunk too large");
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
  isFinal?: boolean;
}): Promise<Uint8Array> {
  if (!Number.isSafeInteger(args.index) || args.index < 0 || args.index > MAX_STREAM_CHUNKS) {
    throw new CryptoSecureError(E.LIMIT, "stream chunk index invalid");
  }
  if (args.wireChunk.length > MAX_CHUNK_WIRE_BYTES) {
    throw new CryptoSecureError(E.LIMIT, "stream chunk too large");
  }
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


/** Stateful sequence/end validator for streamed chunks (Phase 3 hardening). */
export class StreamSequenceValidator {
  private next = 0;
  private ended = false;
  constructor(private opts?: { maxChunks?: number; requireEnd?: boolean }) {}

  accept(index: number, isFinal: boolean): void {
    const max = this.opts?.maxChunks ?? MAX_STREAM_CHUNKS;
    if (this.ended) throw new CryptoSecureError(E.REPLAY, "stream already ended");
    if (!Number.isSafeInteger(index) || index < 0 || index > max) throw new CryptoSecureError(E.LIMIT, "stream chunk index invalid");
    if (index !== this.next) throw new CryptoSecureError(E.REPLAY, "stream chunk sequence mismatch");
    this.next++;
    if (isFinal) this.ended = true;
  }

  assertComplete(): void {
    if (this.opts?.requireEnd && !this.ended) throw new CryptoSecureError(E.BAD_ENVELOPE, "stream missing authenticated end");
  }
}


export function encodeFramedChunk(index: number, wireChunk: Uint8Array, isFinal: boolean): Uint8Array {
  // [4-byte len][1-byte flags][4-byte index][chunk]
  const out = new Uint8Array(9 + wireChunk.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, wireChunk.length + 5); // flags+index+chunk
  out[4] = isFinal ? 1 : 0;
  dv.setUint32(5, index >>> 0);
  out.set(wireChunk, 9);
  return out;
}

export function decodeFramedChunk(buf: Uint8Array): { index: number; isFinal: boolean; wireChunk: Uint8Array; total: number } {
  if (buf.length < 9) throw new CryptoSecureError(E.BAD_ENVELOPE, "framed chunk too short");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const len = dv.getUint32(0);
  if (len < 5 || buf.length < 4 + len) throw new CryptoSecureError(E.BAD_ENVELOPE, "framed chunk truncated");
  const isFinal = buf[4] === 1;
  const index = dv.getUint32(5);
  const wireChunk = buf.slice(9, 4 + len);
  return { index, isFinal, wireChunk, total: 4 + len };
}

export async function decryptFramedChunkStream(args: {
  secret: KemKeysetSecret;
  header: StreamHeader;
  frames: Uint8Array[];
  requireEnd?: boolean;
}): Promise<Uint8Array[]> {
  const v = new StreamSequenceValidator({ requireEnd: args.requireEnd ?? true });
  const out: Uint8Array[] = [];
  for (const frame of args.frames) {
    const { index, isFinal, wireChunk } = decodeFramedChunk(frame);
    v.accept(index, isFinal);
    out.push(await decryptStreamChunk({ secret: args.secret, header: args.header, index, wireChunk, isFinal }));
  }
  v.assertComplete();
  return out;
}

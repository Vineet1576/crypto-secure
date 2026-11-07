/**
 * crypto-secure v3 — Node streaming pipeline (ReadStream/WritableStream).
 */
import { Readable, Writable, Transform, pipeline } from "node:stream";
import { E, CryptoSecureError } from "./errors";
import {
  CHUNK_BYTES,
  encodeStreamPrefix,
  decodeStreamPrefix,
  decryptStreamChunk,
  startStreamEncrypt,
  type StreamHeader,
} from "./stream";
import type { KemKeyset, KemKeysetSecret } from "./kem/hybrid-kem";

/** Encrypt a readable stream → writable pass-through of wire bytes. */
export function encryptStreamPump(args: {
  source: Readable;
  sink: Writable;
  keyset: KemKeyset;
  sid: string;
  cnStart: number;
}): Promise<{ done: () => void }> {
  const enc = startStreamEncrypt({
    keyset: args.keyset,
    sid: args.sid,
    cnStart: args.cnStart,
  });
  args.sink.write(enc.prefix);
  let index = 0;
  let buffer: Buffer[] = [];
  let done = false;
  const pump = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      buffer.push(chunk);
      let total = buffer.reduce((n, b) => n + b.length, 0);
      while (total >= CHUNK_BYTES) {
        const take = Buffer.concat(buffer, total).subarray(0, CHUNK_BYTES);
        buffer = [Buffer.concat(buffer, total).subarray(CHUNK_BYTES)];
        void enc
          .encryptChunk(index++, new Uint8Array(take))
          .then((wire: Uint8Array) => {
            const out = Buffer.from(wire);
            args.sink.write(out);
          })
          .catch((e: unknown) => cb(e as Error));
        total -= CHUNK_BYTES;
      }
      cb();
    },
    flush(cb) {
      const rest = Buffer.concat(buffer);
      if (rest.length > 0) {
        void enc
          .encryptChunk(index++, new Uint8Array(rest))
          .then((wire: Uint8Array) => args.sink.write(Buffer.from(wire)))
          .catch((e: unknown) => cb(e as Error));
        setImmediate(() => cb());
      } else {
        cb();
      }
    },
  });
  pipeline(args.source, pump, (err) => {
    done = true;
    enc.dispose();
    if (err) args.sink.destroy(err as Error);
    else args.sink.end();
  });
  return Promise.resolve({
    done: () => {
      if (!done) args.sink.destroy(new CryptoSecureError(E.INTERNAL, "pump aborted"));
    },
  });
}

/**
 * Decrypt a wire stream produced by encryptStreamPump.
 * Simple buffering decoder (keeps the header until the first full chunk).
 */
export function decryptStreamPump(args: {
  source: Readable;
  secret: KemKeysetSecret;
}): Readable {
  let header: StreamHeader | null = null;
  let headerOffset = 0;
  let buffer: Buffer[] = [];
  let chunkIndex = 0;
  const out = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      buffer.push(chunk);
      const total = Buffer.concat(buffer);
      if (!header) {
        // Need ≥4 bytes to decode prefix length safely.
        if (total.length < 4) {
          cb();
          return;
        }
        try {
          const decoded = decodeStreamPrefix(new Uint8Array(total));
          header = decoded.header;
          headerOffset = decoded.offset;
        } catch (e) {
          cb(e as Error);
          return;
        }
        buffer = [total.subarray(headerOffset)];
      }
      // Slice full wire chunks: CHUNK_BYTES + 16 tag bytes.
      let pending = Buffer.concat(buffer);
      const WIRE_SIZE = CHUNK_BYTES + 16;
      while (header && pending.length >= WIRE_SIZE) {
        const wire = pending.subarray(0, WIRE_SIZE);
        pending = pending.subarray(WIRE_SIZE);
        void decryptStreamChunk({
          secret: args.secret,
          header,
          index: chunkIndex++,
          wireChunk: new Uint8Array(wire),
        })
          .then((plain: Uint8Array) => this.push(Buffer.from(plain)))
          .catch((e: unknown) => cb(e as Error));
      }
      buffer = [pending];
      if (!header) buffer = [total];
      cb();
    },
    flush(cb) {
      const pending = Buffer.concat(buffer);
      if (header && pending.length > 16) {
        void decryptStreamChunk({
          secret: args.secret,
          header,
          index: chunkIndex++,
          wireChunk: new Uint8Array(pending),
        })
          .then((plain: Uint8Array) => {
            this.push(Buffer.from(plain));
            cb();
          })
          .catch((e: unknown) => cb(e as Error));
      } else {
        cb();
      }
    },
  });
  pipeline(args.source, out, (err) => {
    if (err) out.destroy(err as Error);
  });
  return out;
}

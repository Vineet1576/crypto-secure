/**
 * crypto-secure v3 — Node streaming pipeline (ReadStream/WritableStream).
 */
import { Readable, Writable, Transform, pipeline } from "node:stream";
import { E, CryptoSecureError } from "./errors";
import {
  CHUNK_BYTES,
  decodeStreamPrefix,
  decryptStreamChunk,
  startStreamEncrypt,
  type StreamHeader,
} from "./stream";
import type { KemKeyset, KemKeysetSecret } from "./kem/hybrid-kem";

/** Encrypt a readable stream -> writable pass-through of wire bytes. */
export function encryptStreamPump(args: {
  source: Readable;
  sink: Writable;
  keyset: KemKeyset;
  sid: string;
  cnStart: number;
  timeoutMs?: number;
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
  let chain = Promise.resolve();
  const timeoutMs = args.timeoutMs ?? 30_000;
  const withTimeout = async <T>(p: Promise<T>) => {
    let t: any;
    return await Promise.race([
      p,
      new Promise<T>((_, rej) => { t = setTimeout(() => rej(new CryptoSecureError(E.LIMIT, "stream timeout")), timeoutMs); }),
    ]).finally(() => clearTimeout(t));
  };

  let pendingChunk: Buffer | null = null;
  const pump = new Transform({
    transform(chunk: Buffer, _enc2, cb) {
      buffer.push(chunk);
      let total = buffer.reduce((n, b) => n + b.length, 0);
      const jobs: Buffer[] = [];
      while (total >= CHUNK_BYTES) {
        const take = Buffer.concat(buffer, total).subarray(0, CHUNK_BYTES);
        buffer = [Buffer.concat(buffer, total).subarray(CHUNK_BYTES)];
        jobs.push(Buffer.from(take));
        total -= CHUNK_BYTES;
      }
      chain = chain.then(async () => {
        for (const part of jobs) {
          if (pendingChunk) {
            const wire = await withTimeout(enc.encryptChunk(index++, new Uint8Array(pendingChunk), false));
            if (!args.sink.write(Buffer.from(wire))) await new Promise<void>((r) => args.sink.once("drain", r));
          }
          pendingChunk = part;
        }
      }).then(() => cb(), (e) => cb(e as Error));
    },
    flush(cb) {
      const rest = Buffer.concat(buffer);
      chain = chain.then(async () => {
        if (pendingChunk) {
          // if there is rest, pending was not final; emit pending then rest as final
          if (rest.length > 0) {
            const wire = await withTimeout(enc.encryptChunk(index++, new Uint8Array(pendingChunk), false));
            if (!args.sink.write(Buffer.from(wire))) await new Promise<void>((r) => args.sink.once("drain", r));
            const wire2 = await withTimeout(enc.encryptChunk(index++, new Uint8Array(rest), true));
            if (!args.sink.write(Buffer.from(wire2))) await new Promise<void>((r) => args.sink.once("drain", r));
          } else {
            const wire = await withTimeout(enc.encryptChunk(index++, new Uint8Array(pendingChunk), true));
            if (!args.sink.write(Buffer.from(wire))) await new Promise<void>((r) => args.sink.once("drain", r));
          }
        } else if (rest.length > 0) {
          const wire = await withTimeout(enc.encryptChunk(index++, new Uint8Array(rest), true));
          if (!args.sink.write(Buffer.from(wire))) await new Promise<void>((r) => args.sink.once("drain", r));
        } else {
          // empty stream: emit an authenticated empty final chunk
          const wire = await withTimeout(enc.encryptChunk(index++, new Uint8Array(0), true));
          if (!args.sink.write(Buffer.from(wire))) await new Promise<void>((r) => args.sink.once("drain", r));
        }
      }).then(() => cb(), (e) => cb(e as Error));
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
  timeoutMs?: number;
}): Readable {
  let header: StreamHeader | null = null;
  let headerOffset = 0;
  let buffer: Buffer[] = [];
  let chunkIndex = 0;
  let chain = Promise.resolve();
  const timeoutMs = args.timeoutMs ?? 30_000;
  const withTimeout = async <T>(p: Promise<T>) => {
    let t: any;
    return await Promise.race([
      p,
      new Promise<T>((_, rej) => { t = setTimeout(() => rej(new CryptoSecureError(E.LIMIT, "stream timeout")), timeoutMs); }),
    ]).finally(() => clearTimeout(t));
  };

  let pendingWire: Buffer | null = null;
  const out = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      buffer.push(chunk);
      const total = Buffer.concat(buffer);
      if (!header) {
        if (total.length < 4) { cb(); return; }
        try {
          const decoded = decodeStreamPrefix(new Uint8Array(total));
          header = decoded.header;
          headerOffset = decoded.offset;
        } catch (e) { cb(e as Error); return; }
        buffer = [total.subarray(headerOffset)];
      }
      let pending = Buffer.concat(buffer);
      const WIRE_SIZE = CHUNK_BYTES + 16;
      const jobs: Buffer[] = [];
      while (header && pending.length >= WIRE_SIZE) {
        const wire = pending.subarray(0, WIRE_SIZE);
        pending = pending.subarray(WIRE_SIZE);
        jobs.push(Buffer.from(wire));
      }
      buffer = [pending];
      chain = chain.then(async () => {
        for (const wire of jobs) {
          if (pendingWire) {
            const plain = await withTimeout(decryptStreamChunk({ secret: args.secret, header: header!, index: chunkIndex++, wireChunk: new Uint8Array(pendingWire), isFinal: false }));
            this.push(Buffer.from(plain));
          }
          pendingWire = wire;
        }
      }).then(() => cb(), (e) => cb(e as Error));
    },
    flush(cb) {
      const pending = Buffer.concat(buffer);
      chain = chain.then(async () => {
        if (pendingWire) {
          if (pending.length > 16) {
            const plain = await withTimeout(decryptStreamChunk({ secret: args.secret, header: header!, index: chunkIndex++, wireChunk: new Uint8Array(pendingWire), isFinal: false }));
            this.push(Buffer.from(plain));
            const plain2 = await withTimeout(decryptStreamChunk({ secret: args.secret, header: header!, index: chunkIndex++, wireChunk: new Uint8Array(pending), isFinal: true }));
            this.push(Buffer.from(plain2));
          } else {
            const plain = await withTimeout(decryptStreamChunk({ secret: args.secret, header: header!, index: chunkIndex++, wireChunk: new Uint8Array(pendingWire), isFinal: true }));
            this.push(Buffer.from(plain));
          }
        } else if (header && pending.length > 16) {
          const plain = await withTimeout(decryptStreamChunk({ secret: args.secret, header: header!, index: chunkIndex++, wireChunk: new Uint8Array(pending), isFinal: true }));
          this.push(Buffer.from(plain));
        }
      }).then(() => cb(), (e) => cb(e as Error));
    },
  });
  pipeline(args.source, out, (err) => {
    if (err) out.destroy(err as Error);
  });
  return out;
}

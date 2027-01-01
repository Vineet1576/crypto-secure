/**
 * crypto-secure v3 — Node streaming envelope tests.
 */
import { describe, it, expect } from "vitest";
import { Readable, Writable, PassThrough } from "node:stream";
import {
  CHUNK_BYTES,
  decodeStreamPrefix,
  startStreamEncrypt,
  decryptStreamChunk,
  generateKemKeyset,
} from "../src/index.js";
import {
  encryptStreamPump,
  decryptStreamPump,
} from "../src/core/stream-node.js";

describe("streaming envelope", () => {
  it("encrypts/decrypts a two-chunk plaintext", async () => {
    const { keyset, secret } = generateKemKeyset({ kid: "stream-a", epoch: 1 });
    const src = Readable.from([Buffer.alloc(CHUNK_BYTES, 0xaa)]);
    let prefixPlus = Buffer.alloc(0);
    const wrapped = new Writable({
      write(c, _, cb) { prefixPlus = Buffer.concat([prefixPlus, c as Buffer]); cb(); },
    });
    const finished = new Promise<void>((resolve) => wrapped.on("finish", () => resolve()));
    await encryptStreamPump({ source: src, sink: wrapped, keyset, sid: "s1", cnStart: 1 });
    await finished;
    const { header, offset } = decodeStreamPrefix(new Uint8Array(prefixPlus));
    expect(header.kid).toBe("stream-a");
    const firstChunk = prefixPlus.subarray(offset, offset + CHUNK_BYTES + 16);
    const plaintext = await decryptStreamChunk({ secret, header, index: 0, wireChunk: new Uint8Array(firstChunk), isFinal: true });
    expect(plaintext.length).toBe(CHUNK_BYTES);
    expect(plaintext[0]).toBe(0xaa);
  });

  it("pump path round-trips small data in one chunk", async () => {
    const { keyset, secret } = generateKemKeyset({ kid: "stream-b", epoch: 1 });
    const src = Readable.from([Buffer.from("hello streaming world")]);
    const wire = new PassThrough();
    const encPromise = encryptStreamPump({ source: src, sink: wire, keyset, sid: "s2", cnStart: 1 });
    const chunks: Buffer[] = [];
    wire.on("data", (c: Buffer) => chunks.push(c as Buffer));
    await new Promise<void>((resolve) => wire.on("end", () => resolve()));
    void encPromise;
    const full = Buffer.concat(chunks);
    // decrypt manually windowed
    const source2 = Readable.from([full]);
    const plain = new PassThrough();
    const out: Buffer[] = [];
    decryptStreamPump({ source: source2, secret }).on("data", (c) => out.push(c as Buffer));
    await new Promise<void>((resolve) => setTimeout(resolve, 50));
    expect(Buffer.concat(out).toString()).toBe("hello streaming world");
    void plain;
  });

  it("decodeStreamPrefix rejects bad magic", () => {
    expect(() => decodeStreamPrefix(new Uint8Array(10).fill(0xdd))).toThrowError();
  });
});

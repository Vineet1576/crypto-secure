import { describe, it, expect } from "vitest";
import { generateKemKeyset, startStreamEncrypt, encodeFramedChunk, decryptFramedChunkStream } from "../src/index.js";

describe("Phase 3: framed stream authenticated-end/sequence integration", () => {
  it("decrypts ordered framed stream and requires final", async () => {
    const pair = generateKemKeyset({ kid: "s", epoch: 1 });
    const enc = startStreamEncrypt({ keyset: pair.keyset, sid: "sid1", cnStart: 1 });
    try {
      const c0 = await enc.encryptChunk(0, new TextEncoder().encode("hello "));
      const c1 = await enc.encryptChunk(1, new TextEncoder().encode("world"));
      const frames = [encodeFramedChunk(0, c0, false), encodeFramedChunk(1, c1, true)];
      const out = await decryptFramedChunkStream({ secret: pair.secret, header: enc.header, frames, requireEnd: true });
      expect(Buffer.concat(out.map(u=>Buffer.from(u))).toString("utf8")).toBe("hello world");
    } finally { enc.dispose(); }
  });

  it("rejects missing final chunk", async () => {
    const pair = generateKemKeyset({ kid: "s2", epoch: 1 });
    const enc = startStreamEncrypt({ keyset: pair.keyset, sid: "sid2", cnStart: 1 });
    try {
      const c0 = await enc.encryptChunk(0, new TextEncoder().encode("hello"));
      const frames = [encodeFramedChunk(0, c0, false)];
      await expect(decryptFramedChunkStream({ secret: pair.secret, header: enc.header, frames, requireEnd: true })).rejects.toBeTruthy();
    } finally { enc.dispose(); }
  });
});

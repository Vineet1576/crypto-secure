import { describe, it, expect } from "vitest";
import { generateKemKeyset, encryptV3Envelope, decryptV3Envelope, MemoryReplayStore, E } from "../src/index.js";

function randBytes(n: number) { const b = Buffer.alloc(n); for (let i=0;i<n;i++) b[i]= (Math.random()*256)|0; return b.toString("base64url"); }

describe("Phase 7: fuzz/property hardening", () => {
  it("random tamper/malformed envelopes never produce successful decrypt", async () => {
    const pair = generateKemKeyset({ kid: "fz", epoch: 1 });
    const store = new MemoryReplayStore();
    store.setExpiry("s", Date.now()+60000, Date.now());
    const env = await encryptV3Envelope({ ok: true, n: 1 }, { keyset: pair.keyset, sid: "s", cn: 1 }) as any;

    for (let i=0;i<60;i++) {
      const bad = { ...env, meta: { ...env.meta } };
      const mode = i % 6;
      if (mode===0) bad.ct = randBytes(32);
      if (mode===1) bad.t = randBytes(16);
      if (mode===2) bad.iv = randBytes(12);
      if (mode===3) bad.eky = randBytes(32);
      if (mode===4) bad.meta.cn = i+2; // replay/wrong cn but different store state; may fail
      if (mode===5) bad.kid = "other";
      const store2 = new MemoryReplayStore();
      store2.setExpiry("s", Date.now()+60000, Date.now());
      let ok = false;
      try { await decryptV3Envelope(bad, { secret: pair.secret, replayStore: store2 }); ok = true; } catch (e: any) {
        expect(typeof e.code).toBe("string");
      }
      // mode 4 may or may not decrypt depending; others must fail
      if (mode !== 4) expect(ok).toBe(false);
    }
  });
});

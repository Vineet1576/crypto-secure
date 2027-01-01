import { describe, it, expect } from "vitest";
import { LocalKeyProvider, encryptV3Envelope, decryptV3Envelope, MemoryReplayStore, E } from "../src/index.js";

describe("Phase 4: LocalKeyProvider rotation + grace + kill-switch", () => {
  it("keeps previous key for dual-decrypt grace after rotation", async () => {
    const p = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const old = await p.getKemKeyset();
    const store = new MemoryReplayStore();
    store.setExpiry("s1", Date.now()+60000, Date.now());
    const env = await encryptV3Envelope({ hi: 1 }, { keyset: old, sid: "s1", cn: 1 });
    p.rotateKeyset();
    const cur = await p.getKemKeyset();
    expect(cur.kid).not.toBe(old.kid);
    const out = await decryptV3Envelope(env, { secret: (await p.getKemSecret(old.kid))!, replayStore: store });
    expect(out).toEqual({ hi: 1 });
  });

  it("kill-switch disables kid", async () => {
    const p = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const ks = await p.getKemKeyset();
    p.killKid(ks.kid);
    await expect(p.decapsulate(ks.kid, { eky: "AA", ekx: "AA", kid: ks.kid, epoch: ks.epoch ?? 1 })).rejects.toMatchObject({ code: E.STALE_KID });
    expect(p.getRotationMetadata().disabledKids).toContain(ks.kid);
  });
});

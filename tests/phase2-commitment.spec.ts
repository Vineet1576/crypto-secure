import { describe, it, expect } from "vitest";
import { generateKemKeyset, encryptV3Envelope, decryptV3Envelope, MemoryReplayStore, E } from "../src/index.js";

describe("Phase 2: key commitment option", () => {
  it("round-trips when keyCommitment is enabled", async () => {
    const pair = generateKemKeyset({ kid: "kc1", epoch: 1 });
    const store = new MemoryReplayStore();
    store.setExpiry("s1", Date.now()+60000, Date.now());
    const env = await encryptV3Envelope({ ok: true }, { keyset: pair.keyset, sid: "s1", cn: 1, keyCommitment: true });
    expect(typeof (env as any).km).toBe("string");
    const out = await decryptV3Envelope(env, { secret: pair.secret, replayStore: store });
    expect(out).toEqual({ ok: true });
  });

  it("rejects tampered km", async () => {
    const pair = generateKemKeyset({ kid: "kc2", epoch: 1 });
    const store = new MemoryReplayStore();
    store.setExpiry("s2", Date.now()+60000, Date.now());
    const env = await encryptV3Envelope({ ok: true }, { keyset: pair.keyset, sid: "s2", cn: 1, keyCommitment: true }) as any;
    env.km = env.km.slice(0,-2) + "AA";
    await expect(decryptV3Envelope(env, { secret: pair.secret, replayStore: store })).rejects.toMatchObject({ code: E.AUTH });
  });
});

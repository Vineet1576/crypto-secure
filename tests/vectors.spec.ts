import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { decryptV3Envelope, MemoryReplayStore, E } from "../src/index.js";

function fromB64u(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  return new Uint8Array(Buffer.from(b64, "base64"));
}

const fixturePath = path.resolve("tests/fixtures/v3-golden-vector.json");
const fx = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
const secret = {
  ...fx.secret,
  mlkem: fromB64u(fx.secret.mlkem),
  x25519: fromB64u(fx.secret.x25519),
};

describe("golden interop vectors (v3)", () => {
  it("decrypts the committed golden envelope to the expected payload", async () => {
    const store = new MemoryReplayStore();
    store.setExpiry(fx.sid, Date.now() + 60_000, Date.now());
    const out = await decryptV3Envelope(fx.envelope, { secret, replayStore: store, ctx: fx.ctx });
    expect(out).toEqual(fx.payload);
  });

  it("rejects tampered golden envelope (auth)", async () => {
    const store = new MemoryReplayStore();
    store.setExpiry(fx.sid, Date.now() + 60_000, Date.now());
    const tampered = { ...fx.envelope, ct: fx.envelope.ct.slice(0, -2) + (fx.envelope.ct.slice(-2) === "AA" ? "BB" : "AA") };
    await expect(decryptV3Envelope(tampered, { secret, replayStore: store, ctx: fx.ctx })).rejects.toMatchObject({ code: E.AUTH });
  });

  it("rejects wrong context (AAD binding)", async () => {
    const store = new MemoryReplayStore();
    store.setExpiry(fx.sid, Date.now() + 60_000, Date.now());
    await expect(decryptV3Envelope(fx.envelope, { secret, replayStore: store, ctx: "wrong-ctx" })).rejects.toMatchObject({ code: E.AUTH });
  });
});

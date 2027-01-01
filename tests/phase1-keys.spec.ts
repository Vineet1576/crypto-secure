import { describe, it, expect } from "vitest";
import express from "express";
import supertest from "supertest";
import { createExpressMiddleware, LocalKeyProvider, SecureClient, E, verifyKeysetSignatureEd25519 } from "../src/index.js";
import type { FetchLike } from "../src/client/key-manager.js";

function fetchShim(app: express.Express): FetchLike {
  return async (url, init) => {
    const method = (init?.method ?? "GET").toLowerCase() as "get" | "post";
    let req = (supertest(app) as any)[method](url);
    const headers = init?.headers ?? {};
    for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() !== "content-type") req.set(k, v as string);
    if (init?.body !== undefined) req = req.type("application/json").send(init.body as string);
    const res = await req;
    return {
      ok: res.status < 400,
      status: res.status,
      json: async () => (res.headers["content-type"]?.includes("application/json") ? res.body : JSON.parse(res.text)),
      text: async () => res.text,
    };
  };
}

describe("Phase 1: signed keyset + TOFU", () => {
  it("key endpoint returns signed keyset", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider });
    const app = express();
    app.use(express.json());
    app.use(cs.middleware);
    const res = await supertest(app).get("/crypto-secure/keys");
    expect(res.status).toBe(200);
    expect(res.body.publicKey?.v).toBe(3);
    expect(typeof res.body.sig).toBe("string");
    expect(res.body.alg).toBe("ed25519");
    expect(res.body.signingPublicKey?.alg).toBe("ed25519");
    expect(typeof res.body.signingPublicKey?.publicKey).toBe("string");
    const ok = verifyKeysetSignatureEd25519(res.body.publicKey, res.body.sig, res.body.signingPublicKey.publicKey);
    expect(ok).toBe(true);
  });

  it("SecureClient accepts signed keyset and TOFU pins it", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider });
    const app = express();
    app.use(express.json());
    app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app), pinning: "tofu" });
    const out = await client.sendSecure("/echo", { hi: 1 }) as any;
    expect(out.echo.hi).toBe(1);
    // second call uses pinned keyset
    const out2 = await client.sendSecure("/echo", { hi: 2 }) as any;
    expect(out2.echo.hi).toBe(2);
  });

  it("rejects tampered signed keyset", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider });
    const app = express();
    app.use(express.json());
    // tamper middleware: modify key endpoint response
    app.get("/crypto-secure/keys-bad", async (_req, res) => {
      const keyset = await provider.getKemKeyset();
      const sig = await (provider as any).signKeyset(keyset);
      const signingPublicKey = await (provider as any).getKeysetSigningPublicKey();
      const bad = { ...keyset, kid: "tampered-kid" };
      res.json({ publicKey: bad, sig, alg: "ed25519", signingPublicKey });
    });
    app.use(cs.middleware);
    const client = new SecureClient({ fetchFn: fetchShim(app), keysPath: "/crypto-secure/keys-bad", pinning: "tofu" });
    await expect(client.refreshKeyset()).rejects.toMatchObject({ code: E.KEYSET_PIN });
  });

  it("TOFU allows verified rotation but rejects unsigned/unverified change", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider });
    const app = express();
    app.use(express.json());
    app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));

    const client = new SecureClient({ fetchFn: fetchShim(app), pinning: "tofu" });
    await client.sendSecure("/echo", { a: 1 });

    // rotate legitimately (signed by same provider) -> should work
    provider.rotateKeyset();
    const out = await client.sendSecure("/echo", { a: 2 }) as any;
    expect(out.echo.a).toBe(2);

    // now simulate attacker serving different unsigned keyset
    const badApp = express();
    badApp.use(express.json());
    badApp.get("/crypto-secure/keys", async (_req, res) => {
      const other = new LocalKeyProvider({ keysetTtlSec: 3600 });
      const keyset = await other.getKemKeyset();
      res.json({ publicKey: keyset }); // no sig
    });
    const client2 = new SecureClient({ fetchFn: fetchShim(badApp), pinning: "tofu" });
    await client2.refreshKeyset(); // first fetch pins (TOFU)
    // change keyset with no sig
    // easiest: make a new client that already pinned then sees different key
    const badApp2 = express();
    badApp2.get("/crypto-secure/keys", async (_req, res) => {
      const other = new LocalKeyProvider({ keysetTtlSec: 3600 });
      const keyset = await other.getKemKeyset();
      res.json({ publicKey: keyset });
    });
    // Manually simulate: client2 has pin, now force a different keyset response
    const other2 = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const badApp3 = express();
    badApp3.get("/crypto-secure/keys", async (_req, res) => {
      res.json({ publicKey: await other2.getKemKeyset() });
    });
    // client3 first pins badApp2 key, then is pointed to badApp3 (different key, no sig)
    const client3 = new SecureClient({ fetchFn: fetchShim(badApp2), pinning: "tofu" });
    await client3.refreshKeyset();
    // now swap fetch to badApp3 by creating new client with same state is hard; simpler: new client, pin, then change
    // Instead test directly:
    const p1 = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const p2 = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const appA = express(); appA.get("/crypto-secure/keys", async (_r,res)=>{ const k=await p1.getKemKeyset(); res.json({publicKey:k, sig: await (p1 as any).signKeyset(k), signingPublicKey: await (p1 as any).getKeysetSigningPublicKey()}); });
    const appB = express(); appB.get("/crypto-secure/keys", async (_r,res)=>{ const k=await p2.getKemKeyset(); res.json({publicKey:k}); }); // no sig, different key
    const c = new SecureClient({ fetchFn: fetchShim(appA), pinning: "tofu" });
    await c.refreshKeyset();
    (c as any).opts.fetchFn = fetchShim(appB);
    (c as any).opts.forceRefresh = true;
    await expect(c.refreshKeyset()).rejects.toMatchObject({ code: E.KEYSET_PIN });
  });

  it("pinStore persists TOFU pin across clients", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider });
    const app = express();
    app.use(express.json());
    app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const mem = new Map<string, string>();
    const pinStore = { get: (k: string) => mem.get(k) ?? null, set: (k: string, v: string) => { mem.set(k, v); } };
    const c1 = new SecureClient({ fetchFn: fetchShim(app), pinning: "tofu", pinStore });
    await c1.sendSecure("/echo", { a: 1 });
    const c2 = new SecureClient({ fetchFn: fetchShim(app), pinning: "tofu", pinStore });
    const out = await c2.sendSecure("/echo", { a: 2 }) as any;
    expect(out.echo.a).toBe(2);
    const other = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const bad = express();
    bad.get("/crypto-secure/keys", async (_r, res) => { const k = await other.getKemKeyset(); res.json({ publicKey: k }); });
    const c3 = new SecureClient({ fetchFn: fetchShim(bad), pinning: "tofu", pinStore });
    await expect(c3.refreshKeyset()).rejects.toMatchObject({ code: E.KEYSET_PIN });
  });
});

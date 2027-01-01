import { describe, it, expect } from "vitest";
import express from "express";
import supertest from "supertest";
import { createExpressMiddleware, LocalKeyProvider, SecureClient, E, encryptV3Envelope, generateKemKeyset, MemoryReplayStore } from "../src/index.js";
import type { FetchLike } from "../src/client/key-manager.js";

function fetchShim(app: express.Express): FetchLike {
  return async (url, init) => {
    const method = (init?.method ?? "GET").toLowerCase() as "get" | "post";
    let req = (supertest(app) as any)[method](url);
    const headers = init?.headers ?? {};
    for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() !== "content-type") req.set(k, v as string);
    if (init?.body !== undefined) req = req.type("application/json").send(init.body as string);
    const res = await req;
    return { ok: res.status < 400, status: res.status, json: async () => (res.headers["content-type"]?.includes("application/json") ? res.body : JSON.parse(res.text)), text: async () => res.text };
  };
}

describe("Phase 2: version/downgrade + ctx + misuse guards", () => {
  it("rejects downgrade envelope versions (v2) when session is valid", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireSession: true });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    await client.sendSecure("/echo", { ok: 1 }); // establish session
    // manually send v2-looking envelope with valid session header
    const keys = await (await fetchShim(app)("/crypto-secure/keys")).json() as any;
    // reuse session by calling through client internals
    const token = (client as any).session.token;
    const res = await supertest(app).post("/echo").set("x-cs-session", token).send({ v: 2, iv: "x", ct: "y", t: "z" });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(E.BAD_ENVELOPE);
  });

  it("rejects wrong x-cs-version in strict mode", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireSession: true, securityProfile: "strict" });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app), requestCtx: ({ method, path }) => `${method} ${path}` });
    await client.sendSecure("/echo", { ok: 1 });
    const token = (client as any).session.token;
    const res = await supertest(app).post("/echo").set("x-cs-session", token).set("x-cs-version", "2").send({ hello: "plain" });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe(E.BAD_ENVELOPE);
  });

  it("enforces maxCounter misuse guard", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireSession: true, maxCounter: 5 });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    for (let i = 0; i < 5; i++) await client.sendSecure("/echo", { i });
    await expect(client.sendSecure("/echo", { i: 6 })).rejects.toBeTruthy();
  });

  it("strict mode binds request context (method+path) into AAD", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireSession: true, securityProfile: "strict" });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    // Client must send matching ctx
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    // manually do flow with ctx
    await (client as any).ensureSession();
    const { envelope, headers } = await (client as any).encryptRequest({ hi: "ctx" }, { ctx: "POST /echo" });
    const res = await supertest(app).post("/echo").set(headers).send(envelope);
    expect(res.status).toBe(200);
    // wrong ctx should fail
    const { envelope: env2, headers: h2 } = await (client as any).encryptRequest({ hi: "bad" }, { ctx: "POST /other" });
    const res2 = await supertest(app).post("/echo").set(h2).send(env2);
    expect(res2.status).toBe(400);
  });
});

import { describe, it, expect } from "vitest";
import express from "express";
import supertest from "supertest";
import { createExpressMiddleware, LocalKeyProvider, SecureClient, E } from "../src/index.js";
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

describe("Phase 3/5: revoke + schema validation", () => {
  it("session revoke endpoint revokes a session", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireSession: true });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    await client.sendSecure("/echo", { a: 1 });
    const sid = (client as any).session.payload.sid;
    const r = await supertest(app).post("/crypto-secure/session/revoke").send({ sid });
    expect(r.status).toBe(200);
    // old token should be rejected by server (client may auto-rehandshake, so test raw token)
    const token = (client as any).session.token;
    const raw = await supertest(app).post("/echo").set("x-cs-session", token).send({ v: 3, kid:"x",epoch:1,eky:"AA",ekx:"AA",iv:"AAAAAAAAAAAAAAAA",ct:"AQI",t:"AAAAAAAAAAAAAAAAAAAAAA",cd:"identity",pl:0,meta:{sid,cn:99} });
    expect([400,401,409]).toContain(raw.status);
  });

  it("validatePayload hook rejects bad payloads", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({
      provider,
      requireSession: true,
      validatePayload(payload) {
        const p = payload as any;
        if (!p || typeof p.name !== "string") throw new Error("name required");
      },
    });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ ok: true }));
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    await expect(client.sendSecure("/echo", { nope: true })).rejects.toBeTruthy();
  });
});

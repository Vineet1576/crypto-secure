import { describe, it, expect } from "vitest";
import express from "express";
import supertest from "supertest";
import { createExpressMiddleware, LocalKeyProvider, SecureClient } from "../src/index.js";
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

describe("Phase 3 quotas/refresh", () => {
  it("session refresh returns new token", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireSession: true });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    await client.sendSecure("/echo", { a: 1 });
    const token = (client as any).session.token;
    const r = await supertest(app).post("/crypto-secure/session/refresh").set("x-cs-session", token);
    expect(r.status).toBe(200);
    expect(r.body.token).toBeTruthy();
    expect(r.body.sid).toBeTruthy();
  });

  it("perSidRateLimit blocks excessive requests for same session", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireSession: true, perSidRateLimit: { windowMs: 60_000, max: 2 } });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    await client.sendSecure("/echo", { a: 1 });
    await client.sendSecure("/echo", { a: 2 });
    await expect(client.sendSecure("/echo", { a: 3 })).rejects.toBeTruthy();
  });
});

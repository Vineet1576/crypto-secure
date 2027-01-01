import { describe, it, expect } from "vitest";
import express from "express";
import supertest from "supertest";
import { createExpressMiddleware, createMiddlewareCore, LocalKeyProvider, SecureClient } from "../src/index.js";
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

describe("Phase 3 guards", () => {
  it("enforces maxBodyBytes pre-parse limit", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    // normal
    const cs1 = createExpressMiddleware({ provider, requireSession: true, maxBodyBytes: 2_000_000 });
    const app1 = express(); app1.use(express.json()); app1.use(cs1.middleware);
    app1.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client1 = new SecureClient({ fetchFn: fetchShim(app1) });
    const out = await client1.sendSecure("/echo", { small: 1 }) as any;
    expect(out.echo.small).toBe(1);

    // tiny limit rejects encrypted envelopes
    const cs2 = createExpressMiddleware({ provider, requireSession: true, maxBodyBytes: 100 });
    const app2 = express(); app2.use(express.json()); app2.use(cs2.middleware);
    app2.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client2 = new SecureClient({ fetchFn: fetchShim(app2) });
    await expect(client2.sendSecure("/echo", { small: 1 })).rejects.toBeTruthy();
  });

  it("exposes revokeSession on core", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const core = createMiddlewareCore({ provider, requireSession: true });
    expect(typeof core.revokeSession).toBe("function");
    (core.registry as any).register?.("s1", { kid:"k", v:3, epoch:1, mlkem:"AA", x25519:"AQID" }, Date.now()+60000);
    expect(core.registry.get("s1")).toBeTruthy();
    core.revokeSession("s1");
    expect(core.registry.get("s1")).toBeNull();
  });
});

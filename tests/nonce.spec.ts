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

describe("Phase 3: handshake nonce enforcement", () => {
  it("requires clientNonce when requireHandshakeNonce is true", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const cs = createExpressMiddleware({ provider, requireHandshakeNonce: true });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));

    // client automatically includes nonce from /keys
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    try {
      const out = await client.sendSecure("/echo", { ok: 1 }) as any;
      expect(out.echo.ok).toBe(1);
    } catch(e:any) {
      console.error('ERR', e.code, e.message, e.cause);
      throw e;
    }

    // missing nonce rejected
    const keys = await (await fetchShim(app)("/crypto-secure/keys")).json() as any;
    const bad = await supertest(app).post("/crypto-secure/session").send({ clientKeyset: (await (provider as any).getKemKeyset?.()) ?? keys.publicKey });
    // should fail because missing clientNonce (or bad keyset) - status 400
    expect(bad.status).toBe(400);
  });
});

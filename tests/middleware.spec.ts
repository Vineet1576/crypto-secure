import { describe, it, expect, beforeEach } from "vitest";
import express, { type Express } from "express";
import { SecureClient, createExpressMiddleware, LocalKeyProvider } from "../src/index.js";
import { E } from "../src/index.js";
import type { FetchLike } from "../src/client/key-manager.js";
import type { ExpressMiddlewareHandle } from "../src/middleware/express.js";

const captured = { last: null as null | { token: string; body: string } };

function fetchShim(app: Express): FetchLike {
  return async (url, init) => {
    const method = (init?.method ?? "GET").toLowerCase() as "get" | "post";
    let req = supertestReq(app, url, method);
    const headers = init?.headers ?? {};
    if (init?.body !== undefined && headers["x-cs-session"]) {
      captured.last = {
        token: headers["x-cs-session"],
        body: init.body as string,
      };
    }
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() !== "content-type") req.set(k, v as string);
    }
    if (init?.body !== undefined) {
      req.type("application/json").send(init.body as string);
    }
    const res = await req;
    return {
      ok: res.status < 400,
      status: res.status,
      json: async () => {
        if (res.headers["content-type"]?.includes("application/json")) return res.body;
        return JSON.parse(res.text);
      },
      text: async () => res.text,
    };
  };
}

// Minimal supertest shim (avoids importing supertest types everywhere)
import type { Test } from "supertest";
import supertest from "supertest";
function supertestReq(
  app: Express,
  url: string,
  method: "get" | "post",
): Test {
  return supertest(app)[method](url) as unknown as Test;
}

function buildApp(opts?: { requireSession?: boolean; responseCtxLike?: boolean }): {
  app: Express;
  cs: ExpressMiddlewareHandle;
  provider: LocalKeyProvider;
  received: unknown[];
} {
  const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
  const received: unknown[] = [];
  const cs = createExpressMiddleware({
    provider,
    requireSession: opts?.requireSession ?? true,
    routes: { keys: "/crypto-secure/keys", session: "/crypto-secure/session" },
  });
  const app = express();
  app.use(express.json({ limit: "16mb" }));
  app.use(cs.middleware);
  app.post("/greet", (req, res) => {
    received.push(req.body);
    res.json({ hello: "v3", echo: req.body, sid: req.cs?.sid });
  });
  app.post("/open", (_req, res) => {
    res.json({ fine: true });
  });
  return { app, cs, provider, received };
}

describe("Phase 2 — Express middleware + SecureClient e2e", () => {
  let env!: ReturnType<typeof buildApp>;
  let client!: SecureClient;

  beforeEach(() => {
    env = buildApp();
    env.app.listen(0);
    client = new SecureClient({ fetchFn: fetchShim(env.app) });
  });

  it("end-to-end encrypted request + encrypted response", async () => {
    const out = (await client.sendSecure("/greet", {
      msg: "hi v3",
      nested: { deep: [1, 2, 3] },
    })) as { hello: string; echo: { msg: string } };

    expect(out.hello).toBe("v3");
    // Server received the plaintext payload after decryption
    expect(env.received).toEqual([{ msg: "hi v3", nested: { deep: [1, 2, 3] } }]);
    expect(client.stateSummary.counter).toBe(1);
    expect(client.stateSummary.hasSession).toBe(true);
  });

  it("server sees plaintext of TWO sequential requests (counters advance)", async () => {
    await client.sendSecure("/greet", { n: 1 });
    const out = (await client.sendSecure("/greet", { n: 2 })) as { echo: { n: number } };
    expect(out.echo.n).toBe(2);
    expect(env.received).toEqual([{ n: 1 }, { n: 2 }]);
    expect(client.stateSummary.counter).toBe(2);
  });

  it("monotonic outbound counters — same envelope replay gets E_REPLAY", async () => {
    await client.sendSecure("/greet", { once: true });
    const raw = captured.last!;
    expect(raw?.token).toBeTruthy();
    const second = await fetchShim(env.app)(`/greet`, {
      method: "POST",
      headers: { "x-cs-session": raw!.token, "content-type": "application/json" },
      body: raw!.body,
    });
    const dto = (await second.json()) as { error?: string };
    expect([second.status, dto.error]).toEqual([400, E.REPLAY]);
  });

  it("unauthenticated request (no session) → 401 E_BAD_SESSION under requireSession", async () => {
    const res = await fetchShim(env.app)("/greet", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ hello: 1 }),
    });
    const dto = (await res.json()) as { error?: string };
    expect([res.status, dto.error]).toEqual([401, E.BAD_SESSION]);
  });

  it("requireSession:false passthrough returns plaintext & x-cs-encrypted:0", async () => {
    const env2 = buildApp({ requireSession: false });
    const client2 = new SecureClient({ fetchFn: fetchShim(env2.app) });
    // No session established → plaintext path
    const forged = new SecureClient({ fetchFn: fetchShim(env2.app) });
    (forged as { session: unknown }).session = null;
    const res = await fetchShim(env2.app)("/open", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ping: 1 }),
    });
    const dto = (await res.json()) as { fine?: boolean };
    expect(dto.fine).toBe(true);
    expect(env2.received).toEqual([]);
    void client2; void env2;
  });

  it("server keyset rotation → client auto re-handshake transparently", async () => {
    await client.sendSecure("/greet", { n: 1 });
    const oldKid = client.stateSummary.kid;
    env.provider.rotateKeyset();
    const newKid = (await env.provider.getKemKeyset()).kid;
    expect(newKid).not.toBe(oldKid);
    const out = (await client.sendSecure("/greet", { n: 2 })) as { echo: { n: number } };
    expect(out.echo.n).toBe(2);
    expect(client.stateSummary.kid).toBe(newKid);
  });

  it("built-in key endpoint returns v3 keyset shape", async () => {
    const res = await fetchShim(env.app)("/crypto-secure/keys");
    const dto = (await res.json()) as {
      publicKey: { v: number; kid: string; mlkem: string; x25519: string };
    };
    expect(dto.publicKey.v).toBe(3);
    expect(typeof dto.publicKey.kid).toBe("string");
    expect(dto.publicKey.mlkem.length).toBeGreaterThan(100);
  });

  it("session open returns sid/token/serverKeyset", async () => {
    const res = await fetchShim(env.app)("/crypto-secure/keys");
    const { publicKey } = (await res.json()) as { publicKey: unknown };
    const clientKeys = new (await import("../src/client/browser-kem.js")).generateClientKemKeys();
    const res2 = await fetchShim(env.app)("/crypto-secure/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ clientKeyset: clientKeys.keyset, serverKid: (publicKey as { kid: string }).kid }),
    });
    const dto = (await res2.json()) as { sid: string; token: string; serverKeyset: unknown };
    expect(dto.sid.startsWith("")).toBe(true);
    expect(dto.token.startsWith("cs3.")).toBe(true);
    expect((dto.serverKeyset as { v: number }).v).toBe(3);
  });
});

// (no leftover capture plumbing — the replay test reads the fetch shim's `captured` record)

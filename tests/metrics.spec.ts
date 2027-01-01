import { describe, it, expect } from "vitest";
import express from "express";
import supertest from "supertest";
import { createExpressMiddleware, LocalKeyProvider, SecureClient, InMemoryMetricsSink, OtelMetricsSink, type OtelLikeMeter, type OtelLikeCounter } from "../src/index.js";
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

describe("Phase 5: metrics sink", () => {
  it("records decrypt and session events", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const metrics = new InMemoryMetricsSink();
    const cs = createExpressMiddleware({ provider, requireSession: true, metrics });
    const app = express(); app.use(express.json()); app.use(cs.middleware);
    app.post("/echo", (req, res) => res.json({ echo: req.body }));
    const client = new SecureClient({ fetchFn: fetchShim(app) });
    await client.sendSecure("/echo", { a: 1 });
    expect(metrics.counts["crypto_secure.session_open"]).toBeGreaterThan(0);
    expect(metrics.counts["crypto_secure.decrypt_ok"]).toBeGreaterThan(0);
  });

  it("wires OtelMetricsSink to an OTel-like meter (counter reuse + attrs)", () => {
    const calls: { name: string; value: number; attrs?: Record<string, string> }[] = [];
    const created = new Set<string>();
    const meter: OtelLikeMeter = {
      createCounter(name: string): OtelLikeCounter {
        created.add(name);
        return {
          add(value: number, attrs?: Record<string, string>) {
            calls.push({ name, value, attrs });
          },
        };
      },
    };
    const sink = new OtelMetricsSink(meter);
    sink.emit({ name: "crypto_secure.decrypt_ok" });
    sink.emit({ name: "crypto_secure.reject", code: "bad_envelope", kind: "reject" });
    sink.emit({ name: "crypto_secure.reject", code: "replay" });

    // Counters are created once per event name and reused.
    expect(created.size).toBe(2);
    expect(calls.length).toBe(3);
    expect(calls[0]).toMatchObject({ name: "crypto_secure.decrypt_ok", value: 1 });
    expect(calls[1].attrs).toEqual({ code: "bad_envelope", kind: "reject" });
    expect(calls[2].attrs).toEqual({ code: "replay" });
    expect(calls.every((c) => c.value === 1)).toBe(true);
  });
});

import { describe, it, expect } from "vitest";
import {
  createMiddlewareCore,
  LocalKeyProvider,
  MemoryReplayStore,
  generateKemKeyset,
  encryptV3Envelope,
  E,
} from "../src/index.js";
import type { TransportRequest, TransportResponseWriter } from "../src/middleware/core.js";

function mockWriter() {
  const state = { status: 200, headers: {} as Record<string, string>, body: null as unknown };
  const writer: TransportResponseWriter = {
    setStatus(code: number) {
      state.status = code;
      return writer;
    },
    setHeader(k: string, v: string) {
      state.headers[k] = v;
    },
    sendJson(b: unknown) {
      state.body = b;
    },
  };
  return { state, writer };
}

function req(partial: Partial<TransportRequest>): TransportRequest {
  return {
    method: "POST",
    path: "/greet",
    body: undefined,
    headers: {},
    query: {},
    ...partial,
  } as TransportRequest;
}

describe("Phase 4: tenant-scoped provider + replay isolation", () => {
  it("resolves per-tenant keys, provider and replay store", async () => {
    const providerA = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const providerB = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const defaultStore = new MemoryReplayStore();
    const storeB = new MemoryReplayStore();

    const core = createMiddlewareCore({
      provider: providerA,
      replayStore: defaultStore,
      requireSession: true,
      tenant: (r) =>
        typeof r.headers["x-cs-tenant"] === "string" ? (r.headers["x-cs-tenant"] as string) : undefined,
      tenantProvider: (t) => (t === "b" ? providerB : undefined),
      tenantReplayStore: (t) => (t === "b" ? storeB : undefined),
      routes: { keys: "/crypto-secure/keys", session: "/crypto-secure/session" },
    });

    // 1. Keys endpoint serves tenant-specific keysets (different kid per tenant).
    const k1 = mockWriter();
    await core.handle(req({ method: "GET", path: "/crypto-secure/keys", headers: { "x-cs-tenant": "a" } }), k1.writer);
    const k2 = mockWriter();
    await core.handle(req({ method: "GET", path: "/crypto-secure/keys", headers: { "x-cs-tenant": "b" } }), k2.writer);
    const kidA = (k1.state.body as { publicKey: { kid: string } }).publicKey.kid;
    const kidB = (k2.state.body as { publicKey: { kid: string } }).publicKey.kid;
    expect(kidA).toBeTruthy();
    expect(kidB).toBeTruthy();
    expect(kidA).not.toBe(kidB);

    // 2. Tenant B opens a session: signed by provider B, replay state in storeB only.
    const clientKeyset = generateKemKeyset({ kid: "client", epoch: 1 }).keyset;
    const sB = mockWriter();
    await core.handle(
      req({ path: "/crypto-secure/session", headers: { "x-cs-tenant": "b" }, body: { clientKeyset } }),
      sB.writer,
    );
    expect(sB.state.status).toBe(200);
    const sesB = sB.state.body as { sid: string; token: string; serverKeyset: { kid: string } };
    expect(sesB.serverKeyset.kid).toBe(kidB);
    expect(storeB.size).toBe(1);
    expect(defaultStore.size).toBe(0);

    // 3. Tenant B round-trips an encrypted request through its own provider + store.
    const env = await encryptV3Envelope({ hello: "b" }, { keyset: sesB.serverKeyset, sid: sesB.sid, cn: 1 });
    const d1 = mockWriter();
    const res1 = await core.handle(
      req({ path: "/greet", headers: { "x-cs-tenant": "b", "x-cs-session": sesB.token }, body: env }),
      d1.writer,
    );
    expect(res1.done).toBe(false);
    expect(res1.decrypted).toEqual({ hello: "b" });

    // 4. Replaying the same envelope in tenant B's store is rejected (replay guard active).
    const d2 = mockWriter();
    await core.handle(
      req({ path: "/greet", headers: { "x-cs-tenant": "b", "x-cs-session": sesB.token }, body: env }),
      d2.writer,
    );
    expect(d2.state.status).toBe(400);
    expect((d2.state.body as { error: string }).error).toBe(E.REPLAY);

    // 5. Cross-tenant: tenant A cannot verify/use tenant B's session (per-tenant keys).
    const x = mockWriter();
    await core.handle(
      req({ path: "/greet", headers: { "x-cs-tenant": "a", "x-cs-session": sesB.token }, body: env }),
      x.writer,
    );
    expect(x.state.status).toBe(401);
    // Tenant A's replay store never saw tenant B's sid.
    expect(defaultStore.size).toBe(0);

    await core.dispose();
  });
});

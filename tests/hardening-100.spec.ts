import { describe, it, expect } from "vitest";
import { createMiddlewareCore, InMemoryMetricsSink } from "../src/index.js";
import { createEdgeShield } from "../src/middleware/edge-shield.js";
import { LocalKeyProvider } from "../src/core/keys/provider.js";

function req(method: string, path: string, body?: any, headers: Record<string,string> = {}) {
  return { method, path, body, headers, query: {} } as any;
}
function writer() {
  const out: any = { status: 200, headers: {}, body: undefined };
  return { out, w: { setStatus(code:number){ out.status=code; return this; }, setHeader(n:string,v:string){ out.headers[n.toLowerCase()]=v; }, sendJson(b:any){ out.body=b; } } };
}

describe("hardening 100%", () => {
  it("rejects oversized headers (DoS guard)", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const core = createMiddlewareCore({ provider, maxHeaderBytes: 32 });
    const r = writer();
    await core.handle(req("GET","/crypto-secure/keys", undefined, { "x-big": "x".repeat(100) }), r.w as any);
    expect(r.out.status).toBe(431);
    expect(r.out.body.error).toBe("E_LIMIT");
  });

  it("enforces perRouteRateLimit quota", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const core = createMiddlewareCore({ provider, perRouteRateLimit: { windowMs: 60_000, max: 1 } });
    const r1 = writer(); await core.handle(req("GET","/crypto-secure/keys"), r1.w as any);
    const r2 = writer(); await core.handle(req("GET","/crypto-secure/keys"), r2.w as any);
    expect(r1.out.status).toBe(200);
    expect(r2.out.status).toBe(429);
    expect(r2.out.body.error).toBe("E_RATE_LIMIT");
  });

  it("rejects legacy v2 envelope by default for sessioned requests (no silent downgrade)", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const metrics = new InMemoryMetricsSink();
    const events: any[] = [];
    const core = createMiddlewareCore({ provider, metrics, onAudit:(e)=>events.push(e), requireSession: true, decryptRequestBody: true });

    // open session
    const k = writer(); await core.handle(req("GET","/crypto-secure/keys"), k.w as any);
    const serverKeyset = k.out.body.publicKey;
    const { generateKemKeyset } = await import("../src/core/kem/hybrid-kem.js");
    const client = generateKemKeyset();
    const sreq = req("POST","/crypto-secure/session", { clientKeyset: client.keyset, serverKid: serverKeyset.kid, clientNonce: k.out.body.nonce });
    const sres = writer(); await core.handle(sreq, sres.w as any);
    expect(sres.out.status).toBe(200);
    const token = sres.out.body.token;

    // send legacy v2 envelope
    const r = writer();
    await core.handle(req("POST","/api/data", { v: 2, ct: "abc" }, { "x-cs-session": token, "x-cs-version":"3" }), r.w as any);
    expect(r.out.status).toBe(400);
    expect(r.out.body.error).toBe("E_BAD_ENVELOPE");
  });

  it("accepts opt-in legacy v2 decrypt hook (explicit migration kit)", async () => {
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const events: any[] = [];
    const core = createMiddlewareCore({
      provider, onAudit:(e)=>events.push(e), requireSession: true, decryptRequestBody: true,
      allowLegacyV2Decrypt: true,
      legacyDecryptV2: async () => ({ migrated: true }),
    });

    const k = writer(); await core.handle(req("GET","/crypto-secure/keys"), k.w as any);
    const serverKeyset = k.out.body.publicKey;
    const { generateKemKeyset } = await import("../src/core/kem/hybrid-kem.js");
    const client = generateKemKeyset();
    const sreq = req("POST","/crypto-secure/session", { clientKeyset: client.keyset, serverKid: serverKeyset.kid, clientNonce: k.out.body.nonce });
    const sres = writer(); await core.handle(sreq, sres.w as any);
    const token = sres.out.body.token;

    const r = writer();
    const result = await core.handle(req("POST","/api/data", { v: 2, ct: "abc" }, { "x-cs-session": token, "x-cs-version":"3" }), r.w as any);
    expect(result.done).toBe(false);
    expect((result as any).decrypted).toEqual({ migrated: true });
    expect(events.some((e:any)=>e.kind==='legacy_v2')).toBe(true);
  });

  it("edge shield temp-bans repeated probes and audits", async () => {
    const events: any[] = [];
    const shield = createEdgeShield({ onAudit: (e)=>events.push(e), tempBan: { threshold: 2, windowMs: 60_000, banMs: 60_000 }, rateLimit: false });
    const mk = (path:string) => {
      const r: any = { statusCode: 200, body: null, headers: {} , status(c:number){this.statusCode=c; return this;}, setHeader(n:string,v:string){this.headers[n]=v;}, json(b:any){this.body=b; return this;}, end(){} };
      return { req: { path, method: 'GET', headers: { 'x-forwarded-for': '1.2.3.4' } }, res: r };
    };
    let nextCalled = 0;
    const next = ()=>{ nextCalled++; };
    const a = mk('/.env'); shield(a.req, a.res, next);
    const b = mk('/.git/config'); shield(b.req, b.res, next);
    const c = mk('/api/ok'); shield(c.req, c.res, next);
    expect(a.res.statusCode).toBe(404);
    expect(b.res.statusCode).toBe(404);
    expect(c.res.statusCode).toBe(429); // temp banned
    expect(events.some((e:any)=>e.kind==='temp_ban')).toBe(true);
    expect(nextCalled).toBe(0);
  });
});

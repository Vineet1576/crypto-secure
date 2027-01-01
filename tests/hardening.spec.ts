import { describe, it, expect } from "vitest";
import {
  encryptV3Envelope,
  decryptV3Envelope,
  generateKemKeyset,
  MemoryReplayStore,
  E,
  CryptoSecureError,
} from "../src/index.js";
import { parseV3Envelope } from "../src/core/protocol.js";

function makePair() {
  return generateKemKeyset();
}

function storeFor(sid: string) {
  const s = new MemoryReplayStore();
  s.setExpiry(sid, Date.now() + 60_000, Date.now());
  return s;
}

async function makeValidEnvelope(overrides?: { cn?: number; sid?: string; payload?: unknown }) {
  const pair = makePair();
  const cn = overrides?.cn ?? 1;
  const sid = overrides?.sid ?? "sid-test-1";
  const env = await encryptV3Envelope(overrides?.payload ?? { ok: true, n: 1 }, {
    keyset: pair.keyset,
    sid,
    cn,
  });
  return { env, secret: pair.secret, keyset: pair.keyset, sid, cn };
}

describe("hardening: parse/decrypt reject malformed inputs", () => {
  it("rejects non-object envelopes", async () => {
    const { secret, sid } = await makeValidEnvelope();
    for (const bad of [null, undefined, 0, "", "x", [], true]) {
      await expect(decryptV3Envelope(bad, { secret, replayStore: storeFor(sid) })).rejects.toMatchObject({ code: E.BAD_ENVELOPE });
    }
  });

  it("rejects wrong version", async () => {
    const { env, secret, sid } = await makeValidEnvelope();
    await expect(decryptV3Envelope({ ...env, v: 2 }, { secret, replayStore: storeFor(sid) })).rejects.toMatchObject({ code: E.BAD_ENVELOPE });
  });

  it("rejects missing/invalid fields", async () => {
    const { env, secret, sid } = await makeValidEnvelope();
    const required = ["kid", "eky", "ekx", "iv", "ct", "t", "cd", "pl", "meta"] as const;
    for (const k of required) {
      const bad: any = { ...env };
      delete bad[k];
      await expect(decryptV3Envelope(bad, { secret, replayStore: storeFor(sid) })).rejects.toSatisfy((e: any) => e instanceof CryptoSecureError);
    }
  });

  it("rejects bad meta shapes", async () => {
    const { env, secret, sid } = await makeValidEnvelope();
    const cases = [
      { ...env, meta: null },
      { ...env, meta: { sid: "", cn: 1 } },
      { ...env, meta: { sid: "s", cn: 0 } },
      { ...env, meta: { sid: "s", cn: -1 } },
      { ...env, meta: { sid: "s", cn: 1.2 } },
      { ...env, meta: { sid: "s", cn: Number.MAX_SAFE_INTEGER + 1 } },
      { ...env, meta: { sid: 1, cn: 1 } },
    ];
    for (const bad of cases) {
      await expect(decryptV3Envelope(bad, { secret, replayStore: storeFor(sid) })).rejects.toSatisfy((e: any) => e instanceof CryptoSecureError);
    }
  });

  it("rejects invalid base64url fields", async () => {
    const { env, secret, sid } = await makeValidEnvelope();
    for (const k of ["eky", "ekx", "iv", "ct", "t"] as const) {
      const bad: any = { ...env, [k]: "!!!not-base64!!!" };
      await expect(decryptV3Envelope(bad, { secret, replayStore: storeFor(sid) })).rejects.toMatchObject({ code: E.BAD_ENVELOPE });
    }
  });

  it("rejects wrong iv/tag lengths", async () => {
    const { env, secret, sid } = await makeValidEnvelope();
    const shortIv = { ...env, iv: "AQID" }; // 3 bytes
    const shortTag = { ...env, t: "AQID" };
    await expect(decryptV3Envelope(shortIv, { secret, replayStore: storeFor(sid) })).rejects.toMatchObject({ code: E.BAD_ENVELOPE });
    await expect(decryptV3Envelope(shortTag, { secret, replayStore: storeFor(sid) })).rejects.toMatchObject({ code: E.BAD_ENVELOPE });
  });

  it("rejects kid mismatch as STALE_KID (retryable)", async () => {
    const { env, sid } = await makeValidEnvelope();
    const other = makePair();
    await expect(decryptV3Envelope(env, { secret: other.secret, replayStore: storeFor(sid) })).rejects.toMatchObject({ code: E.STALE_KID, retryable: true });
  });

  it("rejects tampered ciphertext/tag/aad-binding as AUTH (no oracle)", async () => {
    const { env: env1, secret: s1, sid: sid1 } = await makeValidEnvelope({ sid: "sid-t1", cn: 1 });
    const ctBytes = Buffer.from(env1.ct.replace(/-/g, "+").replace(/_/g, "/"), "base64");
    ctBytes[0] ^= 0xff;
    const tamperedCt = ctBytes.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    await expect(decryptV3Envelope({ ...env1, ct: tamperedCt }, { secret: s1, replayStore: storeFor(sid1) })).rejects.toMatchObject({ code: E.AUTH });

    const { env: env2, secret: s2, sid: sid2 } = await makeValidEnvelope({ sid: "sid-t2", cn: 1 });
    const tagBytes = Buffer.from(env2.t.replace(/-/g, "+").replace(/_/g, "/"), "base64");
    tagBytes[0] ^= 0xff;
    const tamperedTag = tagBytes.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    await expect(decryptV3Envelope({ ...env2, t: tamperedTag }, { secret: s2, replayStore: storeFor(sid2) })).rejects.toMatchObject({ code: E.AUTH });

    const { env: env3, secret: s3, sid: sid3 } = await makeValidEnvelope({ sid: "sid-t3", cn: 1 });
    await expect(decryptV3Envelope({ ...env3, meta: { ...env3.meta, cn: 2 } }, { secret: s3, replayStore: storeFor(sid3) })).rejects.toMatchObject({ code: E.AUTH });
  });

  it("enforces replay before accepting (same envelope twice)", async () => {
    const { env, secret, sid } = await makeValidEnvelope({ sid: "sid-replay", cn: 1 });
    const replay = storeFor(sid);
    await expect(decryptV3Envelope(env, { secret, replayStore: replay })).resolves.toMatchObject({ ok: true });
    await expect(decryptV3Envelope(env, { secret, replayStore: replay })).rejects.toMatchObject({ code: E.REPLAY });
  });

  it("rejects non-monotonic counter", async () => {
    const pair = makePair();
    const replay = storeFor("s1");
    const e1 = await encryptV3Envelope({ n: 1 }, { keyset: pair.keyset, sid: "s1", cn: 2 });
    await decryptV3Envelope(e1, { secret: pair.secret, replayStore: replay });
    const e2 = await encryptV3Envelope({ n: 2 }, { keyset: pair.keyset, sid: "s1", cn: 1 });
    await expect(decryptV3Envelope(e2, { secret: pair.secret, replayStore: replay })).rejects.toMatchObject({ code: E.REPLAY });
  });

  it("rejects oversized payload (limit)", async () => {
    const pair = makePair();
    const big = "a".repeat(1024);
    const env = await encryptV3Envelope({ big }, { keyset: pair.keyset, sid: "s-big", cn: 1 });
    await expect(decryptV3Envelope(env, { secret: pair.secret, replayStore: storeFor("s-big"), maxPayloadBytes: 16 })).rejects.toSatisfy((e: any) => e instanceof CryptoSecureError);
  });

  it("fuzz: random garbage envelopes never throw non-CryptoSecureError", async () => {
    const pair = makePair();
    const replay = new MemoryReplayStore();
    // register a bunch of sids so we reach deeper validation paths too
    for (let i = 0; i < 50; i++) replay.setExpiry("s" + i, Date.now() + 60_000, Date.now());
    const samples: unknown[] = [
      {}, { v: 3 }, { v: 3, kid: "x" },
      { v: 3, kid: "x", eky: "a", ekx: "b", iv: "c", ct: "d", t: "e", cd: "n", pl: 0, meta: { sid: "s", cn: 1 } },
    ];
    for (let i = 0; i < 40; i++) {
      samples.push({ v: 3, kid: String(i), eky: "AAAA", ekx: "BBBB", iv: "CCCC", ct: "DDDD", t: "EEEE", cd: i % 2 ? "g" : "n", pl: i, meta: { sid: "s" + i, cn: i + 1 } });
    }
    for (const s of samples) {
      try {
        await decryptV3Envelope(s, { secret: pair.secret, replayStore: replay });
      } catch (e) {
        expect(e).toBeInstanceOf(CryptoSecureError);
      }
    }
  });
});

describe("hardening: parseV3Envelope", () => {
  it("accepts a structurally valid envelope", async () => {
    const { env } = await makeValidEnvelope();
    expect(() => parseV3Envelope(env)).not.toThrow();
  });
});

describe("hardening: rate limit hook", () => {
  it("rejects when rateLimit returns false", async () => {
    const { createMiddlewareCore, LocalKeyProvider } = await import("../src/index.js");
    const core = createMiddlewareCore({
      provider: new LocalKeyProvider({ keysetTtlSec: 3600 }),
      rateLimit: () => false,
    });
    let status = 0; let body: any;
    const writer: any = { setStatus(c: number) { status = c; return writer; }, setHeader() {}, sendJson(b: any) { body = b; } };
    const result = await core.handle({ method: "POST", path: "/x", body: {}, headers: {}, query: {} }, writer);
    expect(result.done).toBe(true);
    expect(status).toBe(429);
    expect(body.error).toBe(E.RATE_LIMIT);
  });

  it("allows when under limit", async () => {
    const { createMiddlewareCore, LocalKeyProvider, createInMemoryRateLimiter } = await import("../src/index.js");
    const limiter = createInMemoryRateLimiter({ windowMs: 60_000, max: 2 });
    const core = createMiddlewareCore({
      provider: new LocalKeyProvider({ keysetTtlSec: 3600 }),
      rateLimit: limiter,
      requireSession: false,
    });
    const mk = () => { let status = 200; let body: any; const writer: any = { setStatus(c: number) { status = c; return writer; }, setHeader() {}, sendJson(b: any) { body = b; } }; return { writer, get: () => ({ status, body }) }; };
    const a = mk(); await core.handle({ method: "GET", path: "/crypto-secure/keys", body: undefined, headers: {}, query: {} }, a.writer);
    expect(a.get().status).toBe(200);
    const b = mk(); await core.handle({ method: "GET", path: "/crypto-secure/keys", body: undefined, headers: {}, query: {} }, b.writer);
    expect(b.get().status).toBe(200);
    const c = mk(); await core.handle({ method: "GET", path: "/crypto-secure/keys", body: undefined, headers: {}, query: {} }, c.writer);
    expect(c.get().status).toBe(429);
    expect(c.get().body.error).toBe(E.RATE_LIMIT);
  });
});

describe("phase 0: strict profile + audit", () => {
  it("strict preset defaults requireSession to true", async () => {
    const { createMiddlewareCore, LocalKeyProvider, createStrictMiddlewareOptions } = await import("../src/index.js");
    const core = createMiddlewareCore(createStrictMiddlewareOptions({
      provider: new LocalKeyProvider({ keysetTtlSec: 3600 }),
    }));
    let status = 0; let body: any;
    const writer: any = { setStatus(c: number) { status = c; return writer; }, setHeader() {}, sendJson(b: any) { body = b; } };
    const result = await core.handle({ method: "POST", path: "/x", body: {}, headers: {}, query: {} }, writer);
    expect(result.done).toBe(true);
    expect(status).toBe(401);
    expect(body.error).toBe(E.BAD_SESSION);
  });

  it("emits audit events for reject and session_open", async () => {
    const { createMiddlewareCore, LocalKeyProvider } = await import("../src/index.js");
    const events: any[] = [];
    const core = createMiddlewareCore({
      provider: new LocalKeyProvider({ keysetTtlSec: 3600 }),
      requireSession: true,
      onAudit: (e: any) => events.push(e),
    });
    // reject
    const w1: any = { setStatus() { return w1; }, setHeader() {}, sendJson() {} };
    await core.handle({ method: "POST", path: "/x", body: {}, headers: {}, query: {} }, w1);
    // session open
    const { generateClientKemKeys } = await import("../src/client/browser-kem.js");
    const ck = generateClientKemKeys();
    const keyset = await (core as any).handle ? (await (new LocalKeyProvider({ keysetTtlSec: 3600 })).getKemKeyset()) : null;
    // open via core directly
    const w2: any = { setStatus() { return w2; }, setHeader() {}, sendJson() {}, _body: null as any };
    w2.sendJson = (b: any) => { w2._body = b; };
    const keysRes: any = { setStatus() { return keysRes; }, setHeader() {}, sendJson(b: any) { keysRes._body = b; }, _body: null };
    await core.handle({ method: "GET", path: "/crypto-secure/keys", body: undefined, headers: {}, query: {} }, keysRes);
    const kid = keysRes._body.publicKey.kid;
    await core.handle({ method: "POST", path: "/crypto-secure/session", body: { clientKeyset: ck.keyset, serverKid: kid }, headers: {}, query: {} }, w2);
    expect(events.some(e => e.kind === "reject")).toBe(true);
    expect(events.some(e => e.kind === "session_open" && e.sid)).toBe(true);
  });
});

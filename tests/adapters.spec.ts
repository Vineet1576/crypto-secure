import { describe, it, expect, beforeEach } from "vitest";
import { LocalKeyProvider, SecureClient, E } from "../src/index.js";
import { createFastifyPlugin } from "../src/middleware/fastify.js";
import { createKoaMiddleware } from "../src/middleware/koa.js";
import { createNextSecureHandler } from "../src/middleware/next.js";
import { createNestGuard } from "../src/middleware/nest.js";
import type { FetchLike } from "../src/client/key-manager.js";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return {
    ok: status < 400,
    status,
    headers,
    async json() { return body; },
    async text() { return JSON.stringify(body); },
  };
}

// ---------------- Fastify mock ----------------
function makeFastifyApp(opts?: { requireSession?: boolean }) {
  const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
  const plugin = createFastifyPlugin({ provider, requireSession: opts?.requireSession ?? true });
  const hooks: Record<string, Function[]> = { onRequest: [], onSend: [] };
  const fastify: any = {
    addHook(name: string, fn: Function) { (hooks[name] ??= []).push(fn); },
  };
  // register plugin
  return { provider, plugin, hooks, fastify, ready: () => (plugin as any)(fastify) };
}

function makeFastifyReply() {
  const headers: Record<string, string> = {};
  let statusCode = 200;
  let sentBody: unknown;
  const reply: any = {
    status(code: number) { statusCode = code; return reply; },
    header(name: string, value: string) { headers[name.toLowerCase()] = value; return reply; },
    send(body: unknown) { sentBody = body; return body; },
    get sent() { return sentBody !== undefined; },
  };
  return { reply, headers: () => headers, status: () => statusCode, body: () => sentBody };
}

async function runFastifyRequest(app: Awaited<ReturnType<typeof makeFastifyApp>>, init: {
  method: string; url: string; body?: unknown; headers?: Record<string, string>;
}) {
  if (app.hooks.onRequest.length === 0) await app.ready();
  const req: any = {
    method: init.method,
    url: init.url,
    body: init.body,
    headers: init.headers ?? {},
    query: {},
  };
  const { reply, headers, status, body } = makeFastifyReply();
  // onRequest
  for (const h of app.hooks.onRequest) {
    const out = await h(req, reply);
    // if hook replied (sent) short-circuit
    if (body() !== undefined) return { req, reply, headers: headers(), status: status(), body: body() };
    if (out === reply) return { req, reply, headers: headers(), status: status(), body: body() };
  }
  // simulate route handler returning body
  let payload: any = { ok: true, echo: req.body };
  // onSend
  for (const h of app.hooks.onSend) {
    payload = await h(req, reply, payload);
  }
  return { req, reply, headers: headers(), status: status(), body: payload };
}

function fastifyFetch(app: Awaited<ReturnType<typeof makeFastifyApp>>): FetchLike {
  return async (url, init) => {
    const u = new URL(url, "http://local");
    const r = await runFastifyRequest(app, {
      method: init?.method ?? "GET",
      url: u.pathname + u.search,
      body: init?.body ? JSON.parse(init.body as string) : undefined,
      headers: (init?.headers ?? {}) as Record<string, string>,
    });
    const body = r.body;
    const status = r.status || 200;
    return {
      ok: status < 400,
      status,
      async json() { return typeof body === "string" ? JSON.parse(body) : body; },
      async text() { return typeof body === "string" ? body : JSON.stringify(body); },
    } as any;
  };
}

// ---------------- Koa mock ----------------
function makeKoaApp(opts?: { requireSession?: boolean }) {
  const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
  const mw = createKoaMiddleware({ provider, requireSession: opts?.requireSession ?? true });
  return { provider, mw };
}

async function runKoaRequest(app: ReturnType<typeof makeKoaApp>, init: {
  method: string; path: string; body?: unknown; headers?: Record<string, string>;
}) {
  const ctx: any = {
    method: init.method,
    path: init.path,
    headers: init.headers ?? {},
    query: {},
    request: { body: init.body },
    status: 200,
    body: undefined,
    set(name: string, value: string) { (ctx._headers ??= {})[name.toLowerCase()] = value; },
  };
  let nextCalled = false;
  await app.mw(ctx, async () => {
    nextCalled = true;
    // route handler: echo
    if (ctx.body === undefined) ctx.body = { ok: true, echo: ctx.request.body };
  });
  return { ctx, nextCalled, headers: ctx._headers ?? {}, status: ctx.status, body: ctx.body };
}

function koaFetch(app: ReturnType<typeof makeKoaApp>): FetchLike {
  return async (url, init) => {
    const u = new URL(url, "http://local");
    const r = await runKoaRequest(app, {
      method: init?.method ?? "GET",
      path: u.pathname,
      body: init?.body ? JSON.parse(init.body as string) : undefined,
      headers: (init?.headers ?? {}) as Record<string, string>,
    });
    const status = r.status || 200;
    return {
      ok: status < 400,
      status,
      async json() { return r.body; },
      async text() { return JSON.stringify(r.body); },
    } as any;
  };
}

// ---------------- Next mock ----------------
function makeNextHandler(opts?: { requireSession?: boolean }) {
  const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
  const handler = createNextSecureHandler(async (req: Request) => {
    const body = await req.json().catch(() => ({}));
    return { ok: true, echo: body };
  }, { provider, requireSession: opts?.requireSession ?? true });
  return { provider, handler };
}

function nextFetch(app: ReturnType<typeof makeNextHandler>): FetchLike {
  return async (url, init) => {
    const u = new URL(url, "http://local");
    const req = new Request(u.toString(), {
      method: init?.method ?? "GET",
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: init?.body as string | undefined,
    });
    const res = await (app.handler as any)(req, {});
    const status = res.status;
    const text = await res.text();
    return {
      ok: status < 400,
      status,
      async json() { return JSON.parse(text); },
      async text() { return text; },
    } as any;
  };
}

// ---------------- Nest mock ----------------
function makeNestGuard(opts?: { requireSession?: boolean }) {
  const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
  const Guard = createNestGuard({ provider, requireSession: opts?.requireSession ?? true });
  const guard = new (Guard as any)();
  return { provider, guard };
}

async function runNestRequest(app: ReturnType<typeof makeNestGuard>, init: {
  method: string; path: string; body?: unknown; headers?: Record<string, string>;
}) {
  const headers: Record<string, string> = {};
  let statusCode = 200;
  let sent: unknown;
  const req: any = { method: init.method, path: init.path, body: init.body, headers: init.headers ?? {}, query: {} };
  const res: any = {
    status(code: number) { statusCode = code; return res; },
    setHeader(name: string, value: string) { headers[name.toLowerCase()] = value; },
    json(body: unknown) { sent = body; return body; },
  };
  const ctx: any = { switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }) };
  const allowed = await app.guard.canActivate(ctx);
  return { allowed, req, res, status: statusCode, headers, body: sent };
}

describe("Adapter e2e (mocked frameworks)", () => {
  describe("Fastify plugin", () => {
    it("encrypts request/response end-to-end via SecureClient", async () => {
      const app = makeFastifyApp();
      const client = new SecureClient({ fetchFn: fastifyFetch(app) });
      const out = await client.sendSecure("/greet", { hello: "fastify" }) as any;
      expect(out.echo.hello).toBe("fastify");
      expect(out.ok).toBe(true);
    });

    it("rejects missing session when requireSession=true", async () => {
      const app = makeFastifyApp({ requireSession: true });
      const r = await runFastifyRequest(app, { method: "POST", url: "/greet", body: { x: 1 }, headers: {} });
      expect(r.status).toBe(401);
      expect((r.body as any).error).toBe(E.BAD_SESSION);
    });

    it("exposes key endpoint", async () => {
      const app = makeFastifyApp();
      const r = await runFastifyRequest(app, { method: "GET", url: "/crypto-secure/keys", headers: {} });
      const body = typeof r.body === "string" ? JSON.parse(r.body) : r.body as any;
      expect(body.publicKey?.v).toBe(3);
      expect(typeof body.publicKey?.kid).toBe("string");
    });
  });

  describe("Koa middleware", () => {
    it("encrypts request/response end-to-end via SecureClient", async () => {
      const app = makeKoaApp();
      const client = new SecureClient({ fetchFn: koaFetch(app) });
      const out = await client.sendSecure("/greet", { hello: "koa" }) as any;
      expect(out.echo.hello).toBe("koa");
    });

    it("rejects missing session when requireSession=true", async () => {
      const app = makeKoaApp({ requireSession: true });
      const r = await runKoaRequest(app, { method: "POST", path: "/greet", body: { x: 1 } });
      expect(r.status).toBe(401);
      expect((r.body as any).error).toBe(E.BAD_SESSION);
    });

    it("exposes key endpoint", async () => {
      const app = makeKoaApp();
      const r = await runKoaRequest(app, { method: "GET", path: "/crypto-secure/keys" });
      expect((r.body as any).publicKey?.v).toBe(3);
    });
  });

  describe("Next handler", () => {
    it("encrypts request/response end-to-end via SecureClient", async () => {
      const app = makeNextHandler();
      const client = new SecureClient({ fetchFn: nextFetch(app) });
      const out = await client.sendSecure("http://local/greet", { hello: "next" }) as any;
      expect(out.echo.hello).toBe("next");
    });

    it("rejects missing session when requireSession=true", async () => {
      const app = makeNextHandler({ requireSession: true });
      const req = new Request("http://local/greet", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ x: 1 }) });
      const res = await (app.handler as any)(req, {});
      expect(res.status).toBe(401);
      const body = await res.json();
      expect(body.error).toBe(E.BAD_SESSION);
    });

    it("serves key endpoint", async () => {
      const app = makeNextHandler();
      const req = new Request("http://local/crypto-secure/keys", { method: "GET" });
      const res = await (app.handler as any)(req, {});
      const body = await res.json();
      expect(body.publicKey?.v).toBe(3);
    });
  });

  describe("Nest guard", () => {
    function nestFetch(app: ReturnType<typeof makeNestGuard>): FetchLike {
      return async (url, init) => {
        const u = new URL(url, "http://local");
        const headers: Record<string, string> = {};
        let statusCode = 200;
        let sent: unknown;
        const req: any = { method: init?.method ?? "GET", path: u.pathname, body: init?.body ? JSON.parse(init.body as string) : undefined, headers: (init?.headers ?? {}) as Record<string, string>, query: {} };
        const res: any = {
          status(code: number) { statusCode = code; return res; },
          setHeader(name: string, value: string) { headers[name.toLowerCase()] = value; },
          json(body: unknown) { sent = body; return body; },
        };
        const ctx: any = { switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }) };
        const allowed = await app.guard.canActivate(ctx);
        if (allowed) {
          // simulate route handler
          res.json({ ok: true, echo: req.body, sid: req.cs?.sid });
          if (res._csPending) await res._csPending;
        }
        return {
          ok: statusCode < 400,
          status: statusCode,
          async json() { return sent; },
          async text() { return JSON.stringify(sent); },
        } as any;
      };
    }

    it("encrypts request/response end-to-end via SecureClient", async () => {
      const app = makeNestGuard();
      const client = new SecureClient({ fetchFn: nestFetch(app) });
      const out = await client.sendSecure("http://local/greet", { hello: "nest" }) as any;
      expect(out.echo.hello).toBe("nest");
      expect(typeof out.sid).toBe("string");
    });

    it("rejects missing session when requireSession=true", async () => {
      const app = makeNestGuard({ requireSession: true });
      const r = await runNestRequest(app, { method: "POST", path: "/greet", body: { x: 1 } });
      expect(r.status).toBe(401);
      expect((r.body as any).error).toBe(E.BAD_SESSION);
    });

    it("exposes key endpoint", async () => {
      const app = makeNestGuard();
      const r = await runNestRequest(app, { method: "GET", path: "/crypto-secure/keys" });
      expect((r.body as any).publicKey?.v).toBe(3);
    });
  });
});

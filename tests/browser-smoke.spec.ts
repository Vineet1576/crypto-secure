import { describe, it, expect } from "vitest";
import {
  generateKemKeyset,
  MemoryReplayStore,
  newSessionId,
} from "../src/index.js";
import {
  generateClientKemKeys,
  encryptV3EnvelopeBrowser,
  decryptV3EnvelopeBrowser,
} from "../src/client/browser-kem.js";
import { SecureClient } from "../src/client/key-manager.js";

describe("browser-runtime smoke (WebCrypto/CompressionStream)", () => {
  it("encrypts and decrypts a v3 envelope in browser crypto path", async () => {
    const server = generateKemKeyset({ kid: "browser-smoke", epoch: 1 });
    const sid = newSessionId();
    const store = new MemoryReplayStore();
    store.setExpiry(sid, Date.now() + 60_000, Date.now());

    const env = await encryptV3EnvelopeBrowser({ hello: "browser", n: 42 }, {
      keyset: server.keyset,
      sid,
      cn: 1,
      ctx: "browser-smoke",
    });

    expect(env.v).toBe(3);
    expect(env.kid).toBe("browser-smoke");
    expect(env.meta.cn).toBe(1);

    const out = await decryptV3EnvelopeBrowser(env, { secret: server.secret, replayStore: store, ctx: "browser-smoke" });
    expect(out).toEqual({ hello: "browser", n: 42 });
  });

  it("client key generation works and is structurally valid", () => {
    const c = generateClientKemKeys();
    expect(c.keyset.v).toBe(3);
    expect(typeof c.keyset.kid).toBe("string");
    expect(c.keyset.mlkem.length).toBeGreaterThan(100);
    expect(c.keyset.x25519.length).toBeGreaterThan(20);
  });

  it("SecureClient can run end-to-end with browser-style fetch shim", async () => {
    // Minimal in-memory server using the real core (Node side) but client is the browser-style SecureClient.
    const { createMiddlewareCore, LocalKeyProvider } = await import("../src/index.js");
    const provider = new LocalKeyProvider({ keysetTtlSec: 3600 });
    const core = createMiddlewareCore({ provider, requireSession: true });

    const fetchFn: any = async (url: string, init?: any) => {
      const u = new URL(url, "http://local");
      const body = init?.body ? JSON.parse(init.body) : undefined;
      let status = 200;
      let sent: any;
      const headers: Record<string, string> = {};
      const writer: any = {
        setStatus(c: number) { status = c; return writer; },
        setHeader(n: string, v: string) { headers[n.toLowerCase()] = v; },
        sendJson(b: any) { sent = b; },
      };
      const result = await core.handle({
        method: init?.method ?? "GET",
        path: u.pathname,
        body,
        headers: init?.headers ?? {},
        query: {},
      }, writer);
      // simulate route handler
      if (!result.done) {
        if (result.decrypted !== undefined) body; // no-op
        const responseBody = { ok: true, echo: result.decrypted ?? body };
        if (result.response) {
          const { encryptV3Envelope } = await import("../src/index.js");
          const bundle = result.response as any;
          const cn = bundle.nextCn();
          sent = await encryptV3Envelope(responseBody, { keyset: bundle.clientKeyset, sid: bundle.sid, cn, ctx: bundle.ctx });
          headers["x-cs-encrypted"] = "3";
        } else {
          sent = responseBody;
        }
      }
      return {
        ok: status < 400,
        status,
        async json() { return sent; },
        async text() { return JSON.stringify(sent); },
      };
    };

    const client = new SecureClient({ fetchFn });
    const out = await client.sendSecure("http://local/greet", { hi: "browser" }) as any;
    expect(out.echo.hi).toBe("browser");
  });
});

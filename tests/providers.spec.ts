import { describe, it, expect } from "vitest";
import {
  VaultTransitProvider,
  GcpKmsAutokeyProvider,
  InMemoryBlobStore,
  LocalKeyProvider,
  E,
  CryptoSecureError,
} from "../src/index.js";

describe("VaultTransitProvider (mock fetch — no live Vault)", () => {
  it("constructor requires address+token", () => {
    expect(() => new VaultTransitProvider({ address: "", token: "" })).toThrowError(
      CryptoSecureError,
    );
  });

  it("genesis-wraps and caches a keyset when Vault KV is empty", async () => {
    const b64 = (s: Uint8Array) => Buffer.from(s).toString("base64");
    const iv = new Uint8Array(16).fill(1);
    void iv;
    const mockFetch = (async (url: string, init?: { method?: string; body?: string }) => {
      const m = (init?.method ?? "GET").toUpperCase();
      const body = init?.body ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      if (m === "GET" && url.includes("/secret/data/crypto-secure/kem/latest")) {
        return new Response(JSON.stringify({ errors: [] }), { status: 404 });
      }
      if (m === "POST" && url.includes("/transit/encrypt")) {
        return new Response(
          JSON.stringify({ data: { ciphertext: "vault:v1:F|cipher==" } }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (m === "POST" && url.includes("/secret/data/crypto-secure/kem/")) {
        return new Response(JSON.stringify({ data: { created_time: new Date().toISOString() } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (m === "POST" && url.includes("/transit/sign")) {
        return new Response(
          JSON.stringify({ data: { signature: "vault:v1:" + b64(new Uint8Array(32).fill(2)) } }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("nope", { status: 500 });
    }) as unknown as typeof fetch;

    const provider = new VaultTransitProvider({
      address: "http://vault:8200",
      token: "s.test",
      fetchFn: mockFetch,
    });
    const set = await provider.getKemKeyset();
    expect(set.v).toBe(3);
    expect(typeof set.kid).toBe("string");
    // second call returns from cache (no re-fetch)
    const again = await provider.getKemKeyset();
    expect(again.kid).toBe(set.kid);
  });

  it("production safety: LocalKeyProvider hard-fails (cross-check)", () => {
    const prev = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = "production";
      expect(() => new LocalKeyProvider()).toThrowError(CryptoSecureError);
    } finally {
      if (prev === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prev;
    }
    void E;
  });
});

describe("GcpKmsAutokeyProvider (mock fetch — no live GCP)", () => {
  it("genesis encrypt round-trips via mock KMS", async () => {
    const store = new InMemoryBlobStore();
    const b64 = (s: Uint8Array) => Buffer.from(s).toString("base64url");
    void b64;
    const mockFetch = (async (url: string, init?: { method?: string; body?: string }) => {
      const m = (init?.method ?? "GET").toUpperCase();
      if (m === "POST" && url.includes(":encrypt")) {
        return new Response(
          JSON.stringify({ ciphertext: "Y2lwaGVy" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (m === "POST" && url.includes(":decrypt")) {
        // reverse: return the original plaintext passed to :encrypt in a real impl;
        // here we return a canned signed payload matching the format decrypt expects
        const body = JSON.parse((init?.body ?? "{}") as string) as { ciphertext?: string };
        void body;
        return new Response(
          JSON.stringify({ plaintext: "e30=" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (m === "POST" && url.includes(":sign")) {
        return new Response(
          JSON.stringify({ signature: b64(new Uint8Array(64).fill(3)) }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (m === "GET" && url.includes("cryptoKeyVersions")) {
        return new Response(
          JSON.stringify({ publicKey: "-----BEGIN PUBLIC KEY-----x" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("nope", { status: 500 });
    }) as unknown as typeof fetch;

    const provider = new GcpKmsAutokeyProvider({
      project: "demo",
      location: "global",
      keyRing: "cs3",
      signKeyId: "cs3-session",
      storage: store,
      fetchFn: mockFetch,
      accessToken: "test-token",
    });
    const set = await provider.getKemKeyset();
    expect(set.v).toBe(3);
    const sig = await provider.sign({ keyRef: "session", bytes: new Uint8Array([1, 2, 3]) });
    expect(sig.length).toBe(64);
    const ok = await provider.verify({ keyRef: "session", bytes: new Uint8Array([1, 2, 3]), sig });
    expect(ok).toBe(true); // mock always returns deterministic sig — sign-again matches
  });
});

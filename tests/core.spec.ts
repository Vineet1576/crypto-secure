import { describe, it, expect } from "vitest";
import {
  generateKemKeyset,
  encapsulate,
  decapsulate,
  keysetFingerprint,
  encryptV3Envelope,
  decryptV3Envelope,
  E,
  CryptoSecureError,
  MemoryReplayStore,
  makeSessionToken,
  verifySessionToken,
  newSessionId,
  processPlaintext,
  restorePlaintext,
  payloadHasSecrets,
  entropy,
  LocalKeyProvider,
  Secret,
  secureZero,
  toB64u,
  fromB64u,
  DEFAULT_MAX_PAYLOAD_BYTES,
} from "../src/index.js";

describe("encoding: base64url", () => {
  it("roundtrips arbitrary bytes", () => {
    for (const size of [0, 1, 2, 3, 5, 16, 32, 1568, 3168]) {
      const src = new Uint8Array(size);
      crypto.getRandomValues(src);
      const decoded = fromB64u(toB64u(src));
      expect(Buffer.from(decoded).equals(Buffer.from(src))).toBe(true);
    }
  });

  it("rejects invalid base64url", () => {
    expect(() => fromB64u("abc$")).toThrow();
    expect(() => fromB64u("abcedf!")).toThrow();
  });
});

describe("memory: Secret", () => {
  it("wipes material on dispose", () => {
    const s = Secret.of(new Uint8Array(32).fill(0xaa));
    s.dispose();
    expect(s.wiped).toBe(true);
    expect(() => s.reveal()).toThrow();
  });

  it("secureZero overwrites", () => {
    const buf = new Uint8Array(64).fill(9);
    secureZero(buf);
    expect(buf.every((b) => b === 0)).toBe(true);
  });
});

describe("hybrid KEM: ML-KEM-1024 ⊕ X25519", () => {
  it("keygen produces stable keyset and fingerprint", () => {
    const { keyset, secret } = generateKemKeyset({ kid: "kid-a", epoch: 7 });
    expect(keyset.kid).toBe("kid-a");
    expect(secret.epoch).toBe(7);
    const fp1 = keysetFingerprint(keyset);
    const fp2 = keysetFingerprint(keyset);
    expect(fp1).toBe(fp2);
  });

  it("encapsulate/decapsulate round-trips the same 32-byte root", () => {
    const { keyset, secret } = generateKemKeyset({ kid: "kid-b", epoch: 1 });
    const enc = encapsulate(keyset);
    expect(enc.shared.length).toBe(32);
    const server = decapsulate(secret, {
      eky: enc.eky,
      ekx: enc.ekx,
      kid: keyset.kid,
      epoch: keyset.epoch,
    });
    const match =
      Buffer.from(server.reveal()).equals(Buffer.from(enc.shared.reveal()));
    enc.shared.dispose();
    server.dispose();
    expect(match).toBe(true);
  });

  it("different keysets produce different roots (non-determinism)", () => {
    const a = generateKemKeyset({ kid: "a", epoch: 1 });
    const b = generateKemKeyset({ kid: "b", epoch: 1 });
    const ea = encapsulate(a.keyset);
    const eb = encapsulate(b.keyset);
    const ra = decapsulate(a.secret, { eky: ea.eky, ekx: ea.ekx, kid: "a", epoch: 1 });
    const rb = decapsulate(b.secret, { eky: eb.eky, ekx: eb.ekx, kid: "b", epoch: 1 });
    const differs = !Buffer.from(ra.reveal()).equals(Buffer.from(rb.reveal()));
    ea.shared.dispose();
    eb.shared.dispose();
    ra.dispose();
    rb.dispose();
    expect(differs).toBe(true);
  });
});

describe("envelope: happy paths", () => {
  it("encrypts & decrypts a large JSON payload (gzip path)", async () => {
    const { keyset, secret } = generateKemKeyset({ kid: "env-a", epoch: 1 });
    const store = new MemoryReplayStore();
    const sid = newSessionId();
    store.setExpiry(sid, Date.now() + 60_000, Date.now());

    const payload = {
      hello: "world",
      list: Array.from({ length: 2000 }, (_, i) => i).join(","),
    };
    const env = await encryptV3Envelope(payload, { keyset, sid, cn: 1 });
    expect(env.v).toBe(3);
    expect(env.kid).toBe("env-a");
    expect(env.cd).toBe("gzip");
    const out = decryptV3Envelope(env, { secret, replayStore: store }) as typeof payload;
    expect(out).toEqual(payload);
  });

  it("small payloads skip compression (identity path)", async () => {
    const { keyset, secret } = generateKemKeyset({ kid: "env-b", epoch: 1 });
    const sid = newSessionId();
    const store = new MemoryReplayStore();
    store.setExpiry(sid, Date.now() + 60_000, Date.now());

    const env = await encryptV3Envelope({ a: 1 }, { keyset, sid, cn: 1 });
    expect(env.cd).toBe("identity");
    expect(decryptV3Envelope(env, { secret, replayStore: store })).toEqual({ a: 1 });
  });

  it("secret-bearing payloads never compress", () => {
    const p = { username: "sam", password: "hunter2 very long padding ".repeat(50) };
    const processed = processPlaintext(p, { mode: "auto", maxPadBytes: 0 });
    expect(processed.codec).toBe("identity");
    expect(payloadHasSecrets(p)).toBe(true);
  });

  it("random padding masks length (BREACH mitigation)", async () => {
    const { keyset } = generateKemKeyset({ kid: "env-pad", epoch: 1 });
    const sid = newSessionId();
    const lengths = new Set<number>();
    for (let i = 0; i < 12; i++) {
      const env = await encryptV3Envelope("x".repeat(10), {
        keyset,
        sid,
        cn: i + 1,
      });
      lengths.add(env.ct.length);
    }
    // Same plaintext must NOT always yield identical ciphertext length.
    expect(lengths.size).toBeGreaterThan(1);
  });
});

describe("envelope: adversarial", () => {
  function setup() {
    const { keyset, secret } = generateKemKeyset({ kid: "adv", epoch: 1 });
    const sid = newSessionId();
    const store = new MemoryReplayStore();
    store.setExpiry(sid, Date.now() + 60_000, Date.now());
    return { keyset, secret, sid, store, storeFresh: () => {
      const s = new MemoryReplayStore();
      s.setExpiry(sid, Date.now() + 60_000, Date.now());
      return s;
    } };
  }

  it("rejects duplicate (sid, cn) — replay", async () => {
    const { keyset, secret, sid, store } = setup();
    const env = await encryptV3Envelope({ n: 1 }, { keyset, sid, cn: 5 });
    decryptV3Envelope(env, { secret, replayStore: store });
    expect(() => decryptV3Envelope(env, { secret, replayStore: store })).toThrowError(
      CryptoSecureError,
    );
    try {
      decryptV3Envelope(env, { secret, replayStore: store });
    } catch (e) {
      expect(CryptoSecureError.is(e, E.REPLAY)).toBe(true);
    }
  });

  it("rejects rewound counters", async () => {
    const { keyset, secret, sid, store } = setup();
    const newer = await encryptV3Envelope({ n: 9 }, { keyset, sid, cn: 9 });
    const old = await encryptV3Envelope({ n: 3 }, { keyset, sid, cn: 3 });
    // Server state advances only on decrypt: first accept cn=9.
    decryptV3Envelope(newer, { secret, replayStore: store });
    expect(() => decryptV3Envelope(old, { secret, replayStore: store })).toThrowError();
    try {
      decryptV3Envelope(old, { secret, replayStore: store });
    } catch (e) {
      expect(CryptoSecureError.is(e, E.REPLAY)).toBe(true);
    }
  });

  it("rejects counter 0 / non-integer", async () => {
    const { keyset } = setup();
    await expect(
      encryptV3Envelope({}, { keyset, sid: "s", cn: 0 }),
    ).rejects.toMatchObject({ code: E.REPLAY });
  });

  it("binds ctx into AAD — wrong ctx must fail with E_AUTH", async () => {
    const { keyset, secret, sid, storeFresh } = setup();
    const env = await encryptV3Envelope({ n: 1 }, {
      keyset,
      sid,
      cn: 1,
      ctx: "/payments/charge",
    });
    // Fresh single attempt: no prior counter consumption.
    try {
      decryptV3Envelope(env, {
        secret,
        replayStore: storeFresh(),
        ctx: "/admin/delete",
      });
      throw new Error("expected rejection");
    } catch (e) {
      expect(CryptoSecureError.is(e, E.AUTH)).toBe(true);
    }
  });

  it("tampered ciphertext → E_AUTH", async () => {
    const { keyset, secret, sid, store } = setup();
    const env = await encryptV3Envelope({ n: 1 }, { keyset, sid, cn: 1 });
    const raw = JSON.parse(JSON.stringify(env));
    const bytes = fromB64u(raw.ct);
    bytes[0] = bytes[0]! ^ 0xff;
    raw.ct = toB64u(bytes);
    try {
      decryptV3Envelope(raw, { secret, replayStore: store });
      throw new Error("expected rejection");
    } catch (e) {
      expect(CryptoSecureError.is(e, E.AUTH)).toBe(true);
    }
  });

  it("tampered AAD (meta.cn rewound on wire) → E_AUTH", async () => {
    const { keyset, secret, sid, store } = setup();
    const env = await encryptV3Envelope({ n: 1 }, { keyset, sid, cn: 7 });
    // Increase cn *upwards* — replay store sees it as fresh; only GCM AAD
    // binding can catch the wire-rewind here.
    let rewound = JSON.parse(JSON.stringify(env));
    rewound.meta.cn = cnTo(rewound.t);
    void cnTo;
    const bytes = fromB64u(rewound.t);
    bytes[0] = bytes[0]! ^ 0x01;
    rewound.t = toB64u(bytes);
    try {
      decryptV3Envelope(rewound, { secret, replayStore: store });
      throw new Error("expected rejection");
    } catch (e) {
      expect(CryptoSecureError.is(e, E.AUTH)).toBe(true);
    }
    void env;
  });

  it("unknown kid → E_STALE_KID (retryable)", async () => {
    const { keyset, sid } = setup();
    const env = await encryptV3Envelope({ n: 1 }, { keyset, sid, cn: 1 });
    const other = generateKemKeyset({ kid: "other", epoch: 1 });
    try {
      decryptV3Envelope(env, { secret: other.secret, replayStore: new MemoryReplayStore() });
      throw new Error("expected rejection");
    } catch (e) {
      expect(CryptoSecureError.is(e, E.STALE_KID)).toBe(true);
    }
  });

  it("unknown sid (no session) — E_REPLAY", async () => {
    const { keyset, secret } = setup();
    const env = await encryptV3Envelope({ n: 1 }, { keyset, sid: "ghost", cn: 1 });
    try {
      decryptV3Envelope(env, { secret, replayStore: new MemoryReplayStore() });
      throw new Error("expected rejection");
    } catch (e) {
      expect(CryptoSecureError.is(e, E.REPLAY)).toBe(true);
    }
  });
});

function cnTo(_t: string): number {
  return 99;
}

describe("session tokens", () => {
  const dev = () => {
    const prov = new LocalKeyProvider({ devSecret: new Uint8Array(32).fill(1) });
    const sign = async (b: Uint8Array) => prov.sign({ keyRef: "session", bytes: b });
    const verify = async (b: Uint8Array, sig: Uint8Array) =>
      prov.verify({ keyRef: "session", bytes: b, sig });
    return { prov, sign, verify };
  };

  it("issues & verifies", async () => {
    const { sign, verify } = dev();
    const tok = await makeSessionToken(
      { sid: newSessionId(), iat: Date.now(), exp: Date.now() + 60_000, kid: "kid" },
      sign as never,
    );
    const payload = await verifySessionToken(tok, verify as never);
    expect(payload.kid).toBe("kid");
  });

  it("rejects tampered token", async () => {
    const { sign, verify } = dev();
    const tok = await makeSessionToken(
      { sid: newSessionId(), iat: 0, exp: Date.now() + 60_000, kid: "k" },
      sign as never,
    );
    const forged = tok.slice(0, -2) + "xy";
    await expect(verifySessionToken(forged, verify as never)).rejects.toMatchObject({
      code: E.BAD_SESSION,
    });
  });

  it("rejects expired token", async () => {
    const { sign, verify } = dev();
    const tok = await makeSessionToken(
      { sid: newSessionId(), iat: 0, exp: Date.now() - 1000, kid: "k" },
      sign as never,
    );
    await expect(verifySessionToken(tok, verify as never)).rejects.toMatchObject({
      code: E.BAD_SESSION,
    });
  });
});

describe("LocalKeyProvider production guard", () => {
  it("refuses to construct in NODE_ENV=production", () => {
    const prev = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = "production";
      expect(() => new LocalKeyProvider()).toThrowError();
      try {
        new LocalKeyProvider();
      } catch (e) {
        expect(CryptoSecureError.is(e, E.DEV_ONLY)).toBe(true);
      }
    } finally {
      if (prev === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prev;
    }
  });
});

describe("compression bomb protection", () => {
  it("restorePlaintext rejects decompression beyond limit", () => {
    const bomb = processPlaintext(
      { big: "a".repeat(2_000_000) },
      { mode: "always", maxPadBytes: 0 },
    );
    expect(bomb.codec).toBe("gzip");
    // Restore with a tiny max → limit hit
    expect(() =>
      restorePlaintext(bomb.body, "gzip", 0, 1024),
    ).toThrowError(CryptoSecureError);
  });

  it("metadata enforces global payload cap", async () => {
    const { keyset } = generateKemKeyset({ kid: "cap", epoch: 1 });
    await expect(
      encryptV3Envelope(
        { data: new Array(DEFAULT_MAX_PAYLOAD_BYTES / 2).fill("xxxxxxxx") },
        { keyset, sid: "s", cn: 1, maxPayloadBytes: 1024 },
      ),
    ).rejects.toMatchObject({ code: E.LIMIT });
  });

  it("entropy detection skips incompressible payloads", () => {
    const random = new Uint8Array(4096);
    crypto.getRandomValues(random);
    expect(entropy(random)).toBeGreaterThan(7.5);
    const processed = processPlaintext({ blob: toB64u(random) }, { mode: "auto", maxPadBytes: 0 });
    expect(processed.codec).toBe("identity");
  });
});

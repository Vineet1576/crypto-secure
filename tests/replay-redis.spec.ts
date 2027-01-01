import { describe, it, expect, beforeEach } from "vitest";
import { RedisReplayStore } from "../src/index.js";
import type { RedisLike } from "../src/core/replay-redis.js";

describe("RedisReplayStore (in-memory fake)", () => {
  function fake(): { client: RedisLike; map: Map<string, { v: string; ttlAt: number }> } {
    const map = new Map<string, { v: string; ttlAt: number }>();
    const client: RedisLike = {
      async get(key) {
        const e = map.get(key);
        if (!e) return null;
        if (e.ttlAt < Date.now()) { map.delete(key); return null; }
        return e.v;
      },
      async set(key, value, mode, ttlSec) {
        if (mode === "EX") map.set(key, { v: value, ttlAt: Date.now() + ttlSec * 1000 });
        else map.set(key, { v: value, ttlAt: Date.now() + 3600_000 });
        return "OK";
      },
      async del(key) { return map.delete(key) ? 1 : 0; },
    };
    return { client, map };
  }

  it("advances monotonic counters", async () => {
    const { client } = fake();
    const store = new RedisReplayStore(client);
    await store.bindExpiryAsync("sid-a", Date.now() + 60_000);
    expect(await store.checkAndAdvanceAsync("sid-a", 1)).toBe(true);
    expect(await store.checkAndAdvanceAsync("sid-a", 2)).toBe(true);
  });

  it("rejects rewound or duplicate counters with false", async () => {
    const { client } = fake();
    const store = new RedisReplayStore(client);
    await store.bindExpiryAsync("sid", Date.now() + 60_000);
    await store.checkAndAdvanceAsync("sid", 5);
    expect(await store.checkAndAdvanceAsync("sid", 5)).toBe(false);
    expect(await store.checkAndAdvanceAsync("sid", 2)).toBe(false);
    expect(await store.checkAndAdvanceAsync("sid", 6)).toBe(true);
  });

  it("isolates sessions by sid", async () => {
    const { client } = fake();
    const store = new RedisReplayStore(client);
    await store.bindExpiryAsync("a", Date.now() + 60_000);
    await store.bindExpiryAsync("b", Date.now() + 60_000);
    await store.checkAndAdvanceAsync("a", 1);
    expect(await store.checkAndAdvanceAsync("b", 1)).toBe(true);
  });


  it("atomic lua path (eval) advances and rejects races", async () => {
    const map = new Map<string, { v: string; ttlAt: number }>();
    const client: any = {
      async get(key: string) { const e = map.get(key); if(!e || e.ttlAt < Date.now()) { map.delete(key); return null; } return e.v; },
      async set(key: string, value: string, _mode: string, ttlSec: number) { map.set(key, { v: value, ttlAt: Date.now() + ttlSec*1000 }); return "OK"; },
      async del(key: string) { return map.delete(key) ? 1 : 0; },
      async eval(_script: string, _n: number, key: string, cn: string, ttl: number) {
        const cur = map.get(key);
        if (cur && Number(cn) <= Number(cur.v)) return 0;
        map.set(key, { v: String(cn), ttlAt: Date.now() + Number(ttl)*1000 });
        return 1;
      }
    };
    const store = new RedisReplayStore(client);
    await store.bindExpiryAsync("s", Date.now() + 60_000);
    expect(await store.checkAndAdvanceAsync("s", 1)).toBe(true);
    expect(await store.checkAndAdvanceAsync("s", 1)).toBe(false);
    expect(await store.checkAndAdvanceAsync("s", 2)).toBe(true);
  });
});

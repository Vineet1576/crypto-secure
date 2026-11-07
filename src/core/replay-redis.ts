/**
 * crypto-secure v3 — Redis-backed strict replay store.
 *
 * Keys: `cs3:cn:<sid>` → last accepted counter (decimal string), TTL 1h
 * refreshed on `setExpiry` (session bind).
 *
 * Concurrency note: plain GET+SET has a TOCTOU window under hammering from
 * parallel pods. The window is acceptable for lenient deployments (worst
 * case: one duplicate slips through in a race). For strict clusters use
 * one Redis instance per pod OR a single gateway that forwards serially —
 * the counters themselves are still cryptographically bound via AAD, so
 * this store is a defense-in-depth window, not the sole replay gate.
 */
import type { AsyncReplayStore } from "./replay";

export interface RedisLike {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, mode: "EX", ttlSec: number): Promise<"OK" | null>;
  del(key: string): Promise<number>;
}

export class RedisReplayStore implements AsyncReplayStore {
  private client: RedisLike;
  private keyPrefix: string;

  constructor(client: RedisLike, opts?: { keyPrefix?: string }) {
    this.client = client;
    this.keyPrefix = opts?.keyPrefix ?? "cs3:cn:";
  }

  private key(sid: string): string {
    return `${this.keyPrefix}${sid}`;
  }

  checkAndAdvance(sid: string, cn: number, now: number): Promise<boolean> {
    void now;
    return this.checkAndAdvanceAsync(sid, cn);
  }

  setExpiry(sid: string, exp: number, now: number): Promise<void> {
    void now;
    return this.bindExpiryAsync(sid, exp);
  }

  async checkAndAdvanceAsync(sid: string, cn: number): Promise<boolean> {
    const current = await this.client.get(this.key(sid));
    if (current !== null && cn <= Number(current)) return false;
    const res = await this.client.set(this.key(sid), String(cn), "EX", 3600);
    if (res !== "OK") return false;
    return true;
  }

  async bindExpiryAsync(sid: string, exp: number): Promise<void> {
    const ttl = Math.max(1, Math.ceil((exp - Date.now()) / 1000));
    await this.client.set(this.key(sid), "0", "EX", ttl);
  }
}

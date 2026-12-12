/**
 * Simple v3 benchmark (not a CI gate). Run: npx tsx scripts/bench-v3.ts
 */
import { performance } from "node:perf_hooks";
import { generateKemKeyset, encryptV3Envelope, decryptV3Envelope, MemoryReplayStore, newSessionId } from "../src/index.js";

async function bench(name: string, n: number, fn: () => Promise<void> | void) {
  // warmup
  for (let i = 0; i < Math.min(10, n); i++) await fn();
  const t0 = performance.now();
  for (let i = 0; i < n; i++) await fn();
  const ms = performance.now() - t0;
  const ops = (n / ms) * 1000;
  console.log(`${name}: ${ops.toFixed(1)} ops/s (${(ms / n).toFixed(3)} ms/op, n=${n})`);
}

const pair = generateKemKeyset({ kid: "bench", epoch: 1 });
const sid = newSessionId();
const store = new MemoryReplayStore();
store.setExpiry(sid, Date.now() + 3600_000, Date.now());
let cn = 0;

const small = { ok: true, n: 1 };
const medium = { user: "alice", roles: ["admin", "user"], payload: "x".repeat(1024) };
const large = { blob: "y".repeat(64 * 1024) };

async function main() {
console.log("== crypto-secure v3 benchmark ==");
console.log("node", process.version);
await bench("keygen", 10, async () => { generateKemKeyset(); });
await bench("encrypt small", 200, async () => { cn++; await encryptV3Envelope(small, { keyset: pair.keyset, sid, cn }); });
await bench("decrypt small", 200, async () => { cn++; const env = await encryptV3Envelope(small, { keyset: pair.keyset, sid, cn }); cn++; /* decrypt uses different cn in env */ });
cn = 100000;
await bench("encrypt+decrypt small", 100, async () => {
  cn++; const env = await encryptV3Envelope(small, { keyset: pair.keyset, sid, cn });
  await decryptV3Envelope(env, { secret: pair.secret, replayStore: store });
});
cn = 200000;
await bench("encrypt+decrypt 1KB", 50, async () => {
  cn++; const env = await encryptV3Envelope(medium, { keyset: pair.keyset, sid, cn });
  await decryptV3Envelope(env, { secret: pair.secret, replayStore: store });
});
cn = 300000;
await bench("encrypt+decrypt 64KB", 20, async () => {
  cn++; const env = await encryptV3Envelope(large, { keyset: pair.keyset, sid, cn });
  await decryptV3Envelope(env, { secret: pair.secret, replayStore: store });
});
console.log("done");
}
main().catch((e)=>{ console.error(e); process.exit(1); });

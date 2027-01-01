import { generateKemKeyset, encryptV3Envelope, decryptV3Envelope, MemoryReplayStore } from "../dist/index.mjs";

function rand(n){ return Math.floor(Math.random()*n); }
function b64url(buf){ return Buffer.from(buf).toString('base64url'); }

const pair = generateKemKeyset({ kid: "fz", epoch: 1 });
for (let i=0;i<500;i++){
  const store = new MemoryReplayStore();
  store.setExpiry("s", Date.now()+60000, Date.now());
  const env = await encryptV3Envelope({i, s:"x".repeat(rand(200))}, { keyset: pair.keyset, sid:"s", cn: i+1 });
  const bad = { ...env, meta: { ...env.meta } };
  const m = rand(5);
  if (m===0) bad.ct = b64url(Buffer.alloc(32, rand(255)));
  if (m===1) bad.t = b64url(Buffer.alloc(16, rand(255)));
  if (m===2) bad.iv = b64url(Buffer.alloc(12, rand(255)));
  if (m===3) bad.meta.cn = i+2;
  if (m===4) bad.kid = "other";
  try { await decryptV3Envelope(bad, { secret: pair.secret, replayStore: new MemoryReplayStore() }); } catch {}
}
console.log("fuzz harness ok");

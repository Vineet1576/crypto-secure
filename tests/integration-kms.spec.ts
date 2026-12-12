import { describe, it, expect } from "vitest";
import { VaultTransitProvider, GcpKmsAutokeyProvider, generateKemKeyset, encryptV3Envelope, decryptV3Envelope, MemoryReplayStore, newSessionId } from "../src/index.js";

const hasVault = !!process.env.VAULT_ADDR && !!process.env.VAULT_TOKEN;
const hasGcp = !!process.env.GCP_PROJECT_ID && (!!process.env.GOOGLE_APPLICATION_CREDENTIALS || !!process.env.GCP_KMS_INTEGRATION);

describe.skipIf(!hasVault)("integration: Vault Transit (env-gated)", () => {
  it("signs/verifies and round-trips an envelope", async () => {
    const provider = new VaultTransitProvider({
      addr: process.env.VAULT_ADDR!,
      token: process.env.VAULT_TOKEN!,
      mount: process.env.VAULT_TRANSIT_MOUNT ?? "transit",
      keyName: process.env.VAULT_TRANSIT_KEY ?? "crypto-secure",
      kvMount: process.env.VAULT_KV_MOUNT ?? "secret",
    });
    const keyset = await provider.getKemKeyset();
    expect(keyset.v).toBe(3);
    const sig = await provider.sign({ keyRef: "session", bytes: new TextEncoder().encode("hello") });
    const ok = await provider.verify({ keyRef: "session", bytes: new TextEncoder().encode("hello"), sig });
    expect(ok).toBe(true);

    const sid = newSessionId();
    const store = new MemoryReplayStore();
    store.setExpiry(sid, Date.now() + 60_000, Date.now());
    const env = await encryptV3Envelope({ hi: "vault" }, { keyset, sid, cn: 1 });
    const secret = await provider.getKemSecret(keyset.kid);
    expect(secret).toBeTruthy();
    const out = await decryptV3Envelope(env, { secret: secret!, replayStore: store });
    expect(out).toEqual({ hi: "vault" });
  });
});

describe.skipIf(!hasGcp)("integration: GCP KMS (env-gated)", () => {
  it("wraps/unwraps and round-trips an envelope", async () => {
    const provider = new GcpKmsAutokeyProvider({
      projectId: process.env.GCP_PROJECT_ID!,
      location: process.env.GCP_KMS_LOCATION ?? "global",
      keyRing: process.env.GCP_KMS_KEYRING ?? "crypto-secure",
      key: process.env.GCP_KMS_KEY ?? "crypto-secure-kek",
    });
    const keyset = await provider.getKemKeyset();
    expect(keyset.v).toBe(3);
    const sid = newSessionId();
    const store = new MemoryReplayStore();
    store.setExpiry(sid, Date.now() + 60_000, Date.now());
    const env = await encryptV3Envelope({ hi: "gcp" }, { keyset, sid, cn: 1 });
    const secret = await provider.getKemSecret(keyset.kid);
    const out = await decryptV3Envelope(env, { secret: secret!, replayStore: store });
    expect(out).toEqual({ hi: "gcp" });
  });
});

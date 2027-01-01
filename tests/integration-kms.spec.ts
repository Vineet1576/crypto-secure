import { describe, it, expect } from "vitest";
import { VaultTransitProvider, GcpKmsAutokeyProvider, generateKemKeyset, encryptV3Envelope, decryptV3Envelope, MemoryReplayStore, newSessionId } from "../src/index.js";

const hasVault = !!process.env.VAULT_ADDR && !!process.env.VAULT_TOKEN;
const hasGcp = !!process.env.GCP_PROJECT_ID && (!!process.env.GOOGLE_APPLICATION_CREDENTIALS || !!process.env.GCP_KMS_INTEGRATION);

describe.skipIf(!hasVault)("integration: Vault Transit (env-gated)", () => {
  it("signs/verifies and round-trips an envelope", async () => {
    const provider = new VaultTransitProvider({
      address: process.env.VAULT_ADDR!,
      token: process.env.VAULT_TOKEN!,
      sessionKey: process.env.VAULT_TRANSIT_KEY ?? "cs3-session",
      kemKey: process.env.VAULT_KEM_KEY ?? "cs3-kem",
      namespace: process.env.VAULT_NAMESPACE,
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
    const { InMemoryBlobStore } = await import("../src/core/keys/gcp.js");
    const provider = new GcpKmsAutokeyProvider({
      project: process.env.GCP_PROJECT_ID!,
      location: process.env.GCP_KMS_LOCATION ?? "global",
      keyRing: process.env.GCP_KMS_KEYRING ?? "crypto-secure",
      signKeyId: process.env.GCP_KMS_SIGN_KEY ?? "crypto-secure-sign",
      kemKeyId: process.env.GCP_KMS_KEM_KEY ?? "crypto-secure-kek",
      accessToken: process.env.GCP_ACCESS_TOKEN,
      storage: new InMemoryBlobStore(),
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

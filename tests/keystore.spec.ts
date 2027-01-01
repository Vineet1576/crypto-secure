import { describe, it, expect } from "vitest";
import { saveEncryptedJson, loadEncryptedJson } from "../src/index.js";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

describe("Phase 4: encrypted local keystore", () => {
  it("round-trips encrypted JSON and fails on wrong password", () => {
    const dir = mkdtempSync(join(tmpdir(), "cs-keystore-"));
    const path = join(dir, "keys.json.enc");
    saveEncryptedJson({ path, password: "pw1" }, { kid: "k1", secret: "abc" });
    const out = loadEncryptedJson<{kid:string;secret:string}>({ path, password: "pw1" });
    expect(out.kid).toBe("k1");
    expect(() => loadEncryptedJson({ path, password: "wrong" })).toThrow();
    rmSync(dir, { recursive: true, force: true });
  });
});

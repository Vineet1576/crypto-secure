import { describe, it, expect } from "vitest";
import { MemoryReplayStore, NamespacedReplayStore } from "../src/index.js";

describe("Phase 4: tenant-namespaced replay isolation", () => {
  it("isolates counters by namespace", () => {
    const inner = new MemoryReplayStore();
    const a = new NamespacedReplayStore(inner, "tenant-a");
    const b = new NamespacedReplayStore(inner, "tenant-b");
    const now = Date.now();
    a.setExpiry("s1", now + 60000, now);
    b.setExpiry("s1", now + 60000, now);
    expect(a.checkAndAdvance("s1", 1, now)).toBe(true);
    expect(b.checkAndAdvance("s1", 1, now)).toBe(true); // isolated
    expect(a.checkAndAdvance("s1", 1, now)).toBe(false); // replay in tenant-a
  });
});

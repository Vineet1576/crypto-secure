import { describe, it, expect } from "vitest";
import { StreamSequenceValidator, E } from "../src/index.js";

describe("Phase 3: stream sequence/authenticated end", () => {
  it("accepts in-order chunks and requires final", () => {
    const v = new StreamSequenceValidator({ requireEnd: true });
    v.accept(0, false);
    v.accept(1, false);
    v.accept(2, true);
    expect(() => v.assertComplete()).not.toThrow();
  });
  it("rejects out-of-order or post-end chunks", () => {
    const v = new StreamSequenceValidator({ requireEnd: true });
    v.accept(0, false);
    expect(() => v.accept(2, false)).toThrow();
    const v2 = new StreamSequenceValidator({ requireEnd: true });
    v2.accept(0, true);
    expect(() => v2.accept(1, false)).toThrow();
    expect(() => v2.assertComplete()).not.toThrow();
  });
  it("rejects missing authenticated end when required", () => {
    const v = new StreamSequenceValidator({ requireEnd: true });
    v.accept(0, false);
    expect(() => v.assertComplete()).toThrow();
  });
});

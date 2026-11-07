import { defineConfig } from "tsup";

const base = {
  splitting: false,
  sourcemap: true,
  clean: false,
  target: ["node18", "es2022"],
  dts: true,
  keepNames: true,
};

export default [
  // Backward-compatible Node entry (legacy root + v3 core surface)
  {
    entry: ["src/index.ts"],
    format: ["cjs", "esm"],
    outExtension({ format }) {
      return { js: format === "cjs" ? ".cjs" : ".mjs" };
    },
    ...base,
  },
  // Multi-framework server build
  {
    entry: ["src/server.ts"],
    format: ["cjs", "esm"],
    outExtension({ format }) {
      return { js: format === "cjs" ? ".cjs" : ".mjs" };
    },
    ...base,
  },
  // Client / browser bundle (no node:crypto/node:zlib in the graph)
  {
    entry: ["src/client/browser.ts"],
    format: ["esm"],
    platform: "browser",
    outExtension() {
      return { js: ".browser.mjs" };
    },
    ...base,
  },
];

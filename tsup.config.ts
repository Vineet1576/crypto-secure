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
  // Node entry (v3 core + middleware + client for Node)
  {
    entry: ["src/index.ts"],
    format: ["cjs", "esm"],
    outExtension({ format }) {
      return { js: format === "cjs" ? ".cjs" : ".mjs" };
    },
    ...base,
  },
  // Browser-safe client bundle (no node:crypto/node:zlib in the graph)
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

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
  // Node entry (v3 core + middleware + client for Node).
  // The browser bundle (src/client/browser.ts) is added in Phase 2.
  {
    entry: ["src/index.ts"],
    format: ["cjs", "esm"],
    outExtension({ format }) {
      return { js: format === "cjs" ? ".cjs" : ".mjs" };
    },
    ...base,
  },
];

/**
 * crypto-secure v3 — Node/server entry point.
 *
 *  - core security primitives (Phase 1)
 *  - transport-agnostic middleware core + Express adapter (Phase 2)
 *  - SecureClient (server-to-server / Node client)
 *
 * Browser bundle: `./dist/index.browser.mjs` (built from src/client/browser.ts)
 * Legacy v2 remains the root "main" (`./index.js`) until 3.0 final.
 */
export * from "./core/index.js";
export {
  createMiddlewareCore,
  SessionRegistry,
  type MiddlewareOptions,
  type TransportRequest,
  type TransportResponseWriter,
  type HandleResult,
  type RequestContext,
  type CtxInfo,
  createInMemoryRateLimiter,
} from "./middleware/core.js";
export {
  createExpressMiddleware,
  registerExpress,
  type ExpressMiddlewareHandle,
} from "./middleware/express.js";
export { SecureClient, type KeyManagerOptions, type FetchLike } from "./client/key-manager.js";

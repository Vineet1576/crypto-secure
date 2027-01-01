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
  type AuditEvent,
  createInMemoryRateLimiter,
  createStrictMiddlewareOptions,
} from "./middleware/core.js";
export {
  createExpressMiddleware,
  registerExpress,
  type ExpressMiddlewareHandle,
} from "./middleware/express.js";
export { SecureClient, type KeyManagerOptions, type FetchLike } from "./client/key-manager.js";

export { createEdgeShield, type EdgeShieldOptions } from "./middleware/edge-shield.js";

export { saveEncryptedJson, loadEncryptedJson, type EncryptedJsonStoreOptions } from "./core/keys/file-keystore.js";

export { StreamSequenceValidator } from "./core/stream.js";

export { InMemoryMetricsSink, OtelMetricsSink, type MetricsSink, type MetricsEvent, type OtelLikeMeter, type OtelLikeCounter } from "./core/metrics.js";

export { NamespacedReplayStore } from "./core/replay.js";

export { encodeFramedChunk, decodeFramedChunk, decryptFramedChunkStream } from "./core/stream.js";

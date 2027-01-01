/**
 * crypto-secure v3 — Node/server entry (modern multi-framework build target).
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
export { createFastifyPlugin } from "./middleware/fastify.js";
export { createKoaMiddleware } from "./middleware/koa.js";
export { createNextSecureHandler } from "./middleware/next.js";
export { createNestGuard } from "./middleware/nest.js";
export { SecureClient, type KeyManagerOptions, type FetchLike } from "./client/key-manager.js";
export { encryptStreamPump, decryptStreamPump } from "./core/stream-node.js";
export { startStreamEncrypt, decryptStreamChunk } from "./core/stream.js";

export { createEdgeShield, type EdgeShieldOptions } from "./middleware/edge-shield.js";

export { saveEncryptedJson, loadEncryptedJson, type EncryptedJsonStoreOptions } from "./core/keys/file-keystore.js";

export { StreamSequenceValidator } from "./core/stream.js";

export { InMemoryMetricsSink, OtelMetricsSink, type MetricsSink, type MetricsEvent, type OtelLikeMeter, type OtelLikeCounter } from "./core/metrics.js";

export { NamespacedReplayStore } from "./core/replay.js";

export { encodeFramedChunk, decodeFramedChunk, decryptFramedChunkStream } from "./core/stream.js";

/**
 * crypto-secure v3 — public core API surface.
 */
export { E, CryptoSecureError, type ErrorCode } from "./errors";
export {
  PROTOCOL_VERSION,
  SIZES,
  DEFAULT_MAX_PAYLOAD_BYTES,
  DEFAULT_MAX_CIPHER_BYTES,
  DEFAULT_MAX_PAD_BYTES,
  buildAAD,
  parseMeta,
  parseV3Envelope,
  type V3Envelope,
  type V3Meta,
} from "./protocol";
export { secureZero, Secret, randomBytes } from "./memory";
export type { AEAD } from "./aead";
export { Aes256Gcm, defaultAead } from "./aead-node";
export {
  generateKemKeyset,
  encapsulate,
  decapsulate,
  keysetFingerprint,
  assertKeyset,
  type KemKeyset,
  type KemKeysetSecret,
  type KemEncapsulation,
} from "./kem/hybrid-kem";
export {
  processPlaintext,
  restorePlaintext,
  payloadHasSecrets,
  entropy,
  type CompressionMode,
} from "./compression";
export {
  makeSessionToken,
  verifySessionToken,
  newSessionId,
  assertFreshReplay,
  bindSessionToStore,
  MemoryReplayStore,
  StatelessReplayStore,
  type ReplayStore,
  type AsyncReplayStore,
  type SessionTokenPayload,
  type Signer,
  type Verifier,
} from "./replay";
export {
  KeyProvider,
  LocalKeyProvider,
  keysetSigningBytes,
  signKeyset,
  verifyKeysetSignatureEd25519,
  type SignRequest,
} from "./keys/provider";
export { VaultTransitProvider, type VaultTransitOptions } from "./keys/vault";
export { GcpKmsAutokeyProvider, InMemoryBlobStore, type GcpKmsOptions, type KeysetBlobStore } from "./keys/gcp";
export { RedisReplayStore, type RedisLike } from "./replay-redis";
export {
  encryptV3Envelope,
  decryptV3Envelope,
  decryptV3EnvelopeWithRoot,
  checkSessionBinding,
  type EncryptEnvelopeOptions,
  type DecryptEnvelopeOptions,
} from "./envelope";
export { toB64u, fromB64u } from "./encoding";
export {
  CHUNK_BYTES,
  encodeStreamPrefix,
  decodeStreamPrefix,
  decryptStreamChunk,
  startStreamEncrypt,
  type StreamHeader,
} from "./stream";

export { saveEncryptedJson, loadEncryptedJson, type EncryptedJsonStoreOptions } from "./keys/file-keystore.js";

export { StreamSequenceValidator } from "./stream.js";

export { InMemoryMetricsSink, OtelMetricsSink, type MetricsSink, type MetricsEvent, type OtelLikeMeter, type OtelLikeCounter } from "./metrics.js";

export { NamespacedReplayStore } from "./replay.js";

export { encodeFramedChunk, decodeFramedChunk, decryptFramedChunkStream } from "./stream.js";

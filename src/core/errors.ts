/**
 * crypto-secure v3 — structured errors.
 *
 * Every error thrown by the v3 core carries a stable machine-readable `code`
 * so middleware and clients can branch on behavior (retry, re-handshake,
 * reject) without string-matching messages. Message text is intentionally
 * kept generic to avoid leaking details about keys, payloads or sessions
 * through logs / API error responses.
 */

export const E = {
  /** GCM authentication failed — ciphertext, tag, AAD or key material tampered. */
  AUTH: "E_AUTH",
  /** Session/sid missing, expired, signature invalid or token malformed. */
  BAD_SESSION: "E_BAD_SESSION",
  /** Envelope shape, versions, keyids, or field validation failed. */
  BAD_ENVELOPE: "E_BAD_ENVELOPE",
  /** Replay: non-monotonic counter or stale sid state. */
  REPLAY: "E_REPLAY",
  /** Server no longer holds the referenced keyset (`kid`) — client must refetch. */
  STALE_KID: "E_STALE_KID",
  /** Envelope/payload exceeded configured size or decompression limits. */
  LIMIT: "E_LIMIT",
  /** Key provider backend error (KMS/Vault/file). */
  KEY_PROVIDER: "E_KEY_PROVIDER",
  /** Insecure-by-default guard tripped (e.g. LocalKeyProvider in production). */
  DEV_ONLY: "E_DEV_ONLY",
  /** Encoding/decoding failure (JSON, UTF-8, base64url). */
  ENCODE: "E_ENCODE",
  /** Server keyset changed while TOFU-pinned — rotation must be verified. */
  KEYSET_PIN: "E_KEYSET_PIN",
  /** Rate limit exceeded. */
  RATE_LIMIT: "E_RATE_LIMIT",
  /** Unexpected internal invariant violation. */
  INTERNAL: "E_INTERNAL",
} as const;

export type ErrorCode = (typeof E)[keyof typeof E];

export class CryptoSecureError extends Error {
  readonly code: ErrorCode;
  /**
   * `retryable: true` means the caller may fix the situation and retry
   * (e.g. refetch keyset on STALE_KID, re-handshake on BAD_SESSION).
   */
  readonly retryable: boolean;

  constructor(code: ErrorCode, message: string, opts?: { retryable?: boolean; cause?: unknown }) {
    super(message, opts?.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = "CryptoSecureError";
    this.code = code;
    this.retryable = opts?.retryable ?? false;
  }

  static is(e: unknown, code: ErrorCode): e is CryptoSecureError {
    return e instanceof CryptoSecureError && e.code === code;
  }
}

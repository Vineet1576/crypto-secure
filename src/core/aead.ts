/**
 * crypto-secure v3 — authenticated encryption abstraction.
 *
 * Async contract so the browser (Web Crypto) backend satisfies it natively;
 * the Node backend wraps its synchronous GCM (negligible overhead).
 */

export interface SealArgs {
  key: Uint8Array;
  iv: Uint8Array;
  plaintext: Uint8Array;
  aad?: Uint8Array;
}

export interface OpenArgs {
  key: Uint8Array;
  iv: Uint8Array;
  ct: Uint8Array;
  tag: Uint8Array;
  aad?: Uint8Array;
}

export interface AEAD {
  readonly name: string;
  seal(args: SealArgs): Promise<{ ct: Uint8Array; tag: Uint8Array }>;
  /** Rejects with `CryptoSecureError(E.AUTH)` on authentication failure. */
  open(args: OpenArgs): Promise<Uint8Array>;
}

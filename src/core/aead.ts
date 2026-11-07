/**
 * crypto-secure v3 — authenticated encryption abstraction.
 *
 * `AEAD` is the interface both the Node and browser implementations
 * satisfy; the v3 core only speaks this contract.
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
  seal(args: SealArgs): { ct: Uint8Array; tag: Uint8Array };
  /** Throws `CryptoSecureError(E.AUTH)` on authentication failure. */
  open(args: OpenArgs): Uint8Array;
}

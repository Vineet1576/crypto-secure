/**
 * crypto-secure v3 — browser AEAD backend (Web Crypto).
 *
 * AES-256-GCM with the SAME wire conventions as the Node backend:
 * detached 128-bit tag, 96-bit IV, mandatory AAD. Auth failures become
 * `CryptoSecureError(E.AUTH)` with a generic message (no oracle detail).
 */
import { E, CryptoSecureError } from "./errors";
import type { AEAD } from "./aead";

export class Aes256GcmWebCrypto implements AEAD {
  readonly name = "AES-256-GCM";

  private static keyCache = new WeakMap<Uint8Array, CryptoKey>();

  private static async importKey(key: Uint8Array): Promise<CryptoKey> {
    const cached = Aes256GcmWebCrypto.keyCache.get(key);
    if (cached) return cached;
    const k = await crypto.subtle.importKey(
      "raw",
      key as BufferSource,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"],
    );
    Aes256GcmWebCrypto.keyCache.set(key, k);
    return k;
  }

  private static combined(ct: Uint8Array, tag: Uint8Array): Uint8Array {
    const out = new Uint8Array(ct.length + tag.length);
    out.set(ct, 0);
    out.set(tag, ct.length);
    return out;
  }

  async seal(args: {
    key: Uint8Array;
    iv: Uint8Array;
    plaintext: Uint8Array;
    aad?: Uint8Array;
  }): Promise<{ ct: Uint8Array; tag: Uint8Array }> {
    const cryptoKey = await Aes256GcmWebCrypto.importKey(args.key);
    const opts: AesGcmParams = { name: "AES-GCM", iv: args.iv as BufferSource, tagLength: 128 };
    if (args.aad) opts.additionalData = args.aad as BufferSource;
    const sealed = await crypto.subtle.encrypt(opts, cryptoKey, args.plaintext as BufferSource);
    const bytes = new Uint8Array(sealed);
    // Web Crypto appends the tag — split it off to match the wire format.
    const tag = bytes.slice(bytes.length - 16);
    const ct = bytes.slice(0, bytes.length - 16);
    return { ct, tag };
  }

  async open(args: {
    key: Uint8Array;
    iv: Uint8Array;
    ct: Uint8Array;
    tag: Uint8Array;
    aad?: Uint8Array;
  }): Promise<Uint8Array> {
    const cryptoKey = await Aes256GcmWebCrypto.importKey(args.key);
    const opts: AesGcmParams = { name: "AES-GCM", iv: args.iv as BufferSource, tagLength: 128 };
    if (args.aad) opts.additionalData = args.aad as BufferSource;
    try {
      const plaintext = await crypto.subtle.decrypt(
        opts,
        cryptoKey,
        Aes256GcmWebCrypto.combined(args.ct, args.tag) as BufferSource,
      );
      return new Uint8Array(plaintext);
    } catch {
      throw new CryptoSecureError(E.AUTH, "cipher authentication failed");
    }
  }
}

export const defaultWebCryptoAead: AEAD = new Aes256GcmWebCrypto();

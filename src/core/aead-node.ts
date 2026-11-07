/**
 * AES-256-GCM (96-bit IV, 128-bit tag, detached tag) — Node backend.
 *
 * Intentionally isolated in its own module (`node:crypto` import) so the
 * browser bundle never pulls it in. Authentication failures become
 * `CryptoSecureError(E.AUTH)` with a generic message.
 */
import * as nodeCrypto from "node:crypto";
import { E, CryptoSecureError } from "./errors";
import type { AEAD } from "./aead";

export class Aes256Gcm implements AEAD {
  readonly name = "AES-256-GCM";

  async seal(args: {
    key: Uint8Array;
    iv: Uint8Array;
    plaintext: Uint8Array;
    aad?: Uint8Array;
  }): Promise<{ ct: Uint8Array; tag: Uint8Array }> {
    const cipher = nodeCrypto.createCipheriv("aes-256-gcm", args.key, args.iv);
    if (args.aad) cipher.setAAD(args.aad);
    const ct = Buffer.concat([cipher.update(args.plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return { ct, tag };
  }

  async open(args: {
    key: Uint8Array;
    iv: Uint8Array;
    ct: Uint8Array;
    tag: Uint8Array;
    aad?: Uint8Array;
  }): Promise<Uint8Array> {
    const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", args.key, args.iv, {
      authTagLength: 16,
    });
    if (args.aad) decipher.setAAD(args.aad);
    decipher.setAuthTag(args.tag);
    try {
      return Buffer.concat([decipher.update(args.ct), decipher.final()]);
    } catch {
      throw new CryptoSecureError(E.AUTH, "cipher authentication failed");
    }
  }
}

/** Default AEAD backend used by the whole v3 core. */
export const defaultAead: AEAD = new Aes256Gcm();

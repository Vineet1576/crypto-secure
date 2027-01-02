import { randomBytes, createCipheriv, createDecipheriv, scryptSync } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

export interface EncryptedJsonStoreOptions {
  path: string;
  password: string;
}

function deriveKey(password: string, salt: Uint8Array): Uint8Array {
  return new Uint8Array(scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 }));
}

export function saveEncryptedJson(opts: EncryptedJsonStoreOptions, data: unknown): void {
  mkdirSync(dirname(opts.path), { recursive: true });
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = deriveKey(opts.password, salt);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const pt = Buffer.from(JSON.stringify(data), "utf8");
  const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = {
    v: 1,
    alg: "scrypt+aes-256-gcm",
    salt: salt.toString("base64url"),
    iv: iv.toString("base64url"),
    tag: tag.toString("base64url"),
    ct: ct.toString("base64url"),
  };
  writeFileSync(opts.path, JSON.stringify(payload), { encoding: "utf8", mode: 0o600 });
}

export function loadEncryptedJson<T = unknown>(opts: EncryptedJsonStoreOptions): T {
  const payload = JSON.parse(readFileSync(opts.path, "utf8"));
  if (payload?.v !== 1) throw new Error("unsupported encrypted keystore version");
  const salt = Buffer.from(payload.salt, "base64url");
  const iv = Buffer.from(payload.iv, "base64url");
  const tag = Buffer.from(payload.tag, "base64url");
  const ct = Buffer.from(payload.ct, "base64url");
  const key = deriveKey(opts.password, salt);
  if (tag.length !== 16) throw new Error("invalid auth tag length");
  const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(pt.toString("utf8")) as T;
}

/**
 * crypto-secure v3 — browser bundle entry.
 * Import: `crypto-secure/v3/browser`
 */
export {
  generateClientKemKeys,
  encryptV3EnvelopeBrowser,
  decryptV3EnvelopeBrowser,
  processPlaintextBrowser,
  restorePlaintextBrowser,
  type ClientKemKeys,
  type BrowserEncryptOptions,
} from "./browser-kem.js";
export {
  SecureClient,
  type KeyManagerOptions,
  type FetchLike,
} from "./key-manager.js";
export {
  E,
  CryptoSecureError,
  MemoryReplayStore,
  makeSessionToken,
  verifySessionToken,
  newSessionId,
  type V3Envelope,
} from "../core/index.js";

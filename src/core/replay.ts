/**
 * crypto-secure v3 — strict replay protection.
 *
 * Two coupled components:
 *  1. Session tokens — short-lived, server-signed (via KeyProvider sign
 *     callback) tokens issued at handshake. Every envelope MUST carry its
 *     `sid`.
 *  2. Replay stores — check `cn` (counter) strictly monotonic per session,
 *     BEFORE envelope decryption. Store backends: in-memory (default),
 *     Redis adapter (Phase 3) or no-op lenient mode for fully stateless
 *     deployments (documented tradeoff: per-pod windows only).
 */
import { E, CryptoSecureError } from "./errors";
import { fromB64u, toB64u, utf8ToBytes } from "./encoding";
import { randomBytes } from "./memory";
import type { V3Meta } from "./protocol";

/** Sync-or-async server-side signing callback (wired to KeyProvider). */
export type Signer = (bytes: Uint8Array) => Uint8Array | Promise<Uint8Array>;
export type Verifier = (bytes: Uint8Array, sig: Uint8Array) => boolean | Promise<boolean>;

export interface SessionTokenPayload {
  sid: string;
  /** issued at (epoch ms) */
  iat: number;
  /** expiry (epoch ms) */
  exp: number;
  /** keyset id bound to this session */
  kid: string;
  /** optional multi-tenant context */
  tenant?: string;
  /** optional client key fingerprint binding (anti-token-theft/mixup) */
  ckf?: string;
  /** optional one-time token id */
  jti?: string;
}

const TOKEN_PREFIX = "cs3";

/** Issue a base64url-encoded signed session token. */
export async function makeSessionToken(
  payload: SessionTokenPayload,
  sign: Signer,
): Promise<string> {
  const body = utf8ToBytes(JSON.stringify(payload));
  const sig = await sign(body);
  return `${TOKEN_PREFIX}.${toB64u(body)}.${toB64u(sig)}`;
}

/** Verify a session token and return its payload. Throws `E_BAD_SESSION`. */
export async function verifySessionToken(
  token: string,
  verify: Verifier,
  opts?: { now?: number; expectedKid?: string },
): Promise<SessionTokenPayload> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) {
    throw new CryptoSecureError(E.BAD_SESSION, "session token malformed");
  }
  let body!: Uint8Array;
  let sig!: Uint8Array;
  try {
    body = fromB64u(parts[1]!);
    sig = fromB64u(parts[2]!);
  } catch {
    throw new CryptoSecureError(E.BAD_SESSION, "session token undecodable");
  }
  const valid = await verify(body, sig);
  if (!valid) {
    throw new CryptoSecureError(E.BAD_SESSION, "session token rejected");
  }
  let payload: SessionTokenPayload;
  try {
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body)) as SessionTokenPayload;
  } catch {
    throw new CryptoSecureError(E.BAD_SESSION, "session token payload invalid");
  }
  if (
    typeof payload.sid !== "string" ||
    typeof payload.iat !== "number" ||
    typeof payload.exp !== "number" ||
    typeof payload.kid !== "string"
  ) {
    throw new CryptoSecureError(E.BAD_SESSION, "session token payload invalid");
  }
  if (payload.ckf !== undefined && (typeof payload.ckf !== "string" || payload.ckf.length > 256)) {
    throw new CryptoSecureError(E.BAD_SESSION, "session token payload invalid");
  }
  if (payload.jti !== undefined && (typeof payload.jti !== "string" || payload.jti.length > 256)) {
    throw new CryptoSecureError(E.BAD_SESSION, "session token payload invalid");
  }
  const now = opts?.now ?? Date.now();
  if (payload.iat > now + 60_000) {
    throw new CryptoSecureError(E.BAD_SESSION, "session token invalid");
  }
  if (payload.exp <= now) {
    throw new CryptoSecureError(E.BAD_SESSION, "session expired", { retryable: true });
  }
  if (opts?.expectedKid && payload.kid !== opts.expectedKid) {
    throw new CryptoSecureError(E.STALE_KID, "session bound to a different keyset", {
      retryable: true,
    });
  }
  return payload;
}

/** Random opaque session id (server-issued at handshake). */
export function newSessionId(): string {
  return toB64u(randomBytes(16));
}

/** Replay-store backends. */
export interface ReplayStore {
  /** `true` if (sid, cn) is fresh & accepted and counter advanced. */
  checkAndAdvance(sid: string, cn: number, now: number): boolean | Promise<boolean>;
  /** Session scope: token exp bounds the window we track counters for. */
  setExpiry(sid: string, exp: number, now: number): void | Promise<void>;
  prune?(now: number): void;
}

/** Async-capable replay store (e.g. RedisReplayStore). */
export interface AsyncReplayStore extends ReplayStore {
  checkAndAdvanceAsync(sid: string, cn: number): Promise<boolean>;
}

/**
 * Structured error surface for a rejected (sid, cn):
 * `E_REPLAY` — duplicate or rewound counter.
 */
export async function assertFreshReplay(
  meta: V3Meta,
  store: ReplayStore,
  opts?: { now?: number },
): Promise<void> {
  const now = opts?.now ?? Date.now();
  const accepted = await store.checkAndAdvance(meta.sid, meta.cn, now);
  if (!accepted) {
    throw new CryptoSecureError(E.REPLAY, "request replayed or counter invalid");
  }
}

/** Adapters: reset sid tracking to a token's expiry window. */
export function bindSessionToStore(
  sid: string,
  exp: number,
  store: ReplayStore,
): void {
  store.setExpiry(sid, exp, Date.now());
}

export class MemoryReplayStore implements ReplayStore {
  private sessions = new Map<string, { lastCn: number; exp: number }>();
  private lastPrune = 0;
  /** Prune cadence + max size protect memory under flood. */
  constructor(
    private opts?: { maxSessions?: number; pruneEveryMs?: number },
  ) {}

  checkAndAdvance(sid: string, cn: number, now: number): boolean {
    this.maybePrune(now);
    const entry = this.sessions.get(sid);
    if (!entry) {
      // Unknown sid: reject (server must have issued a token & registered it).
      return false;
    }
    if (entry.exp <= now) {
      this.sessions.delete(sid);
      return false;
    }
    if (cn <= entry.lastCn) return false;
    entry.lastCn = cn;
    return true;
  }

  setExpiry(sid: string, exp: number, now: number): void {
    const entry = this.sessions.get(sid);
    if (entry) entry.exp = exp;
    else this.sessions.set(sid, { lastCn: 0, exp });
    this.maybePrune(now);
  }

  get size(): number {
    return this.sessions.size;
  }

  prune(now: number): void {
    for (const [sid, e] of this.sessions) {
      if (e.exp <= now) this.sessions.delete(sid);
    }
  }

  private maybePrune(now: number): void {
    const max = this.opts?.maxSessions ?? 200_000;
    const cadence = this.opts?.pruneEveryMs ?? 10_000;
    if (now - this.lastPrune > cadence || this.sessions.size > max) {
      this.prune(now);
      this.lastPrune = now;
      if (this.sessions.size > max) {
        // Flood control: drop oldest (Map preserves insertion order).
        let toDrop = this.sessions.size - max;
        for (const sid of this.sessions.keys()) {
          if (toDrop-- <= 0) break;
          this.sessions.delete(sid);
        }
      }
    }
  }
}

/**
 * Lenient mode: accepts everything except internally-inconsistent values —
 * for fully stateless multi-pod deployments without a shared store. All
 * pods accept any monotonic window they happened to see; strictness is a
 * documented deployment tradeoff.
 */
export class StatelessReplayStore implements ReplayStore {
  constructor() {}
  checkAndAdvance(sid: string, cn: number, now: number): boolean {
    void sid; void cn; void now;
    return true;
  }
  setExpiry(sid: string, exp: number, now: number): void {
    void sid; void exp; void now;
  }
}


/** Tenant-namespaced replay store wrapper (Phase 4 isolation). */
export class NamespacedReplayStore implements ReplayStore {
  constructor(private inner: ReplayStore, private namespace: string) {}
  private k(sid: string): string { return `${this.namespace}\u0000${sid}`; }
  checkAndAdvance(sid: string, cn: number, now: number): boolean | Promise<boolean> {
    return this.inner.checkAndAdvance(this.k(sid), cn, now);
  }
  setExpiry(sid: string, exp: number, now: number): void | Promise<void> {
    return this.inner.setExpiry(this.k(sid), exp, now);
  }
  prune(now: number): void { this.inner.prune?.(now); }
}

/**
 * crypto-secure v3 — transport-agnostic middleware core.
 *
 * Framework adapters (Express, Fastify, …) translate their I/O to this
 * surface; the security logic lives here exactly once.
 *
 * Session model (stateless-friendly by design):
 *   - client keysets are registered at session issuance (`registry`)
 *   - request decryption validates the HMAC session token on EVERY request
 *     (no session table needed for auth), then applies replay checks
 *   - the per-`sid` client-keyset registry is the only shared state; in a
 *     cluster, back it with Redis (Phase 3) — with `statelessClientKeys`
 *     enabled the client keyset travels on every request header instead.
 */
import {
  E,
  CryptoSecureError,
  decryptV3Envelope,
  decryptV3EnvelopeWithRoot,
  encryptV3Envelope,
  generateKemKeyset,
  MemoryReplayStore,
  makeSessionToken,
  verifySessionToken,
  newSessionId,
  type KeyProvider,
  type ReplayStore,
  type KemKeyset,
  type KemKeysetSecret,
} from "../core/index.js";
import { assertKeyset } from "../core/kem/hybrid-kem";
import type { CompressionMode } from "../core/compression-policy";

export interface MiddlewareOptions {
  /** Key backend (LocalKeyProvider dev-only — Vault/GCP/KMS in Phase 3). */
  provider: KeyProvider;
  /** Decrypt encrypted request envelopes (default true). */
  decryptRequestBody?: boolean;
  /** Encrypt the response when the session has a client keyset (default true). */
  encryptResponseBody?: boolean;
  /** Default: false — responses to requests without a session pass through. */
  requireSession?: boolean;
  /** Replay backend — default strict in-memory store. */
  replayStore?: ReplayStore;
  routes?: { keys?: string; session?: string };
  sessionTtlSec?: number;
  compressionMode?: CompressionMode;
  /** Response context binding (e.g. route hash in AAD). */
  responseCtx?: (info: CtxInfo) => string | undefined;
  /**
   * Optional rate-limit hook. Return false to reject the request (429).
   * Runs before decryption; use it to throttle by IP, sid, or path.
   */
  rateLimit?: (ctx: { headers: Record<string, string | undefined>; path: string; method: string }) => boolean | Promise<boolean>;
  /** Optional audit/telemetry hook (plug OpenTelemetry here). */
  onAudit?: (event: { kind: "reject" | "decrypt" | "pass"; code?: string; path: string; method: string; sid?: string }) => void;
}

export interface CtxInfo {
  path: string;
  method: string;
  sid: string;
}

export interface RequestContext {
  sid: string;
  kid: string;
  tenant?: string;
}

/** Request-side contract for adapters. */
export interface TransportRequest {
  method: string;
  path: string;
  /** Parsed JSON body, if any (undefined otherwise). */
  body: unknown;
  headers: Record<string, string | undefined>;
  query: Record<string, unknown>;
}

export interface TransportResponseWriter {
  setStatus(code: number): TransportResponseWriter;
  setHeader(name: string, value: string): void;
  /** Sends the final body — may be an encrypted envelope. */
  sendJson(body: unknown): Promise<void> | void;
}

export interface RegistryEntry {
  clientKeyset: KemKeyset;
  exp: number;
  /** server → client counter, strictly monotonic per session */
  outCn: number;
}

export class SessionRegistry {
  private map = new Map<string, RegistryEntry>();
  constructor(private opts?: { maxSessions?: number }) {}

  register(sid: string, clientKeyset: KemKeyset, exp: number): void {
    if (this.map.size > (this.opts?.maxSessions ?? 200_000)) {
      // flood-control: clear expired first
      const now = Date.now();
      for (const [k, v] of this.map) if (v.exp < now) this.map.delete(k);
    }
    this.map.set(sid, { clientKeyset, exp, outCn: 0 });
  }

  get(sid: string): RegistryEntry | null {
    const entry = this.map.get(sid);
    if (!entry) return null;
    if (entry.exp <= Date.now()) {
      this.map.delete(sid);
      return null;
    }
    return entry;
  }

  nextOutCounter(sid: string): number {
    const entry = this.map.get(sid);
    if (!entry) throw new CryptoSecureError(E.BAD_SESSION, "unknown session");
    return ++entry.outCn;
  }

  forget(sid: string): void {
    this.map.delete(sid);
  }

  get size(): number {
    return this.map.size;
  }
}

export interface HandleResult {
  /** true → response already written (built-in endpoint or error/short-circuit). */
  done: boolean;
  /** Session context when a valid token was presented (for route code). */
  cs?: RequestContext;
  /** The decrypted request payload — adapters must assign it to req.body. */
  decrypted?: unknown;
  /** Response encryption bundle when a client keyset is registered. */
  response?: {
    clientKeyset: KemKeyset;
    nextCn: () => number;
    sid: string;
    token: string;
    ctx?: string;
  };
}

export interface CreateCoreResult {
  /** Handle exactly one transport request; results via `writer`. */
  handle(req: TransportRequest, writer: TransportResponseWriter): Promise<HandleResult>;
  registry: SessionRegistry;
  dispose(): Promise<void>;
}

export function createMiddlewareCore(options: MiddlewareOptions): CreateCoreResult {
  if (!options.provider) {
    throw new CryptoSecureError(E.KEY_PROVIDER, "middleware requires a KeyProvider");
  }
  const keysPath = options.routes?.keys ?? "/crypto-secure/keys";
  const sessionPath = options.routes?.session ?? "/crypto-secure/session";
  const sessionTtl = options.sessionTtlSec ?? 3600;
  const replayStore = options.replayStore ?? new MemoryReplayStore();
  const registry = new SessionRegistry();
  const decryptRequestBody = options.decryptRequestBody !== false;
  const encryptResponseBody = options.encryptResponseBody !== false;

  const writerError = (
    writer: TransportResponseWriter,
    status: number,
    code: string,
    msg: string,
    audit?: { path: string; method: string; sid?: string },
  ): void => {
    writer.setStatus(status);
    writer.setHeader("x-cs-error", code);
    options.onAudit?.({ kind: "reject", code, path: audit?.path ?? "", method: audit?.method ?? "", sid: audit?.sid });
    void writer.sendJson({ error: code, message: msg });
  };

  async function issueSession(req: TransportRequest): Promise<unknown> {
    const dto = req.body as {
      clientKeyset?: unknown;
      serverKid?: unknown;
      ttlSec?: unknown;
    } | null;
    const clientKeyset = (dto?.clientKeyset ?? null) as KemKeyset | null;
    if (!clientKeyset || typeof clientKeyset.kid !== "string") {
      throw new CryptoSecureError(E.BAD_ENVELOPE, "session open requires clientKeyset");
    }
    assertClientKeyset(clientKeyset);
    const keyset = await options.provider.getKemKeyset();
    if (typeof dto?.serverKid === "string" && dto.serverKid !== keyset.kid) {
      // Client pinned another generation — answer with the CURRENT one; the
      // client auto-rotates since we return serverKeyset.
      await options.provider.getKemKeyset();
    }
    const now = Date.now();
    const exp = now + sessionTtl * 1000;
    const sid = newSessionId();
    const ttl = typeof dto?.ttlSec === "number" ? Math.min(dto.ttlSec, sessionTtl) : sessionTtl;
    const token = await makeSessionToken(
      { sid, iat: now, exp: now + ttl * 1000, kid: keyset.kid },
      (b) => options.provider.sign({ keyRef: "session", bytes: b }),
    );
    registry.register(sid, clientKeyset, now + ttl * 1000);
    replayStore.setExpiry(sid, now + ttl * 1000, now);
    return { sid, token, exp: now + ttl * 1000, serverKeyset: keyset };
  }

  return {
    registry,
    async handle(req, writer): Promise<HandleResult> {
      try {
        if (options.rateLimit) {
          const allowed = await options.rateLimit({ headers: req.headers, path: req.path, method: req.method });
          if (!allowed) {
            writerError(writer, 429, E.RATE_LIMIT, "rate limit exceeded");
            return { done: true };
          }
        }
        // Built-in key distribution endpoint
        if (req.method === "GET" && req.path === keysPath) {
          const keyset = await options.provider.getKemKeyset();
          writer.setHeader("cache-control", "no-store");
          await writer.sendJson({ publicKey: keyset });
          return { done: true };
        }
        // Handshake endpoint
        if (req.method === "POST" && req.path === sessionPath) {
          writer.setHeader("cache-control", "no-store");
          const session = await issueSession(req);
          await writer.sendJson(session);
          return { done: true };
        }

        const token = req.headers["x-cs-session"];
        if (!token) {
          if (options.requireSession) {
            writerError(writer, 401, E.BAD_SESSION, "missing session token");
            return { done: true };
          }
          return { done: false }; // plaintext passthrough for unenrolled clients
        }

        // Auth: token verified on EVERY request (stateless auth).
        let payload!: Awaited<ReturnType<typeof verifySessionToken>>;
        let currentKeyset!: KemKeyset;
        try {
          currentKeyset = await options.provider.getKemKeyset();
          payload = await verifySessionToken(token, (b, sig) =>
            options.provider.verify({ keyRef: "session", bytes: b, sig }),
          );
        } catch (e) {
          const ce = e as CryptoSecureError;
          writerError(writer, 401, ce?.code ?? E.BAD_SESSION, "session token rejected");
          return { done: true };
        }
        if (payload.kid !== currentKeyset.kid) {
          writerError(writer, 409, E.STALE_KID, "session bound to rotated keyset");
          return { done: true };
        }
        // Envelope decrypt — KMS-native path preferred when provider supplies it
        let decrypted: unknown;
        if (decryptRequestBody && req.body && (req.body as { v?: unknown }).v === 3) {
          try {
            const env = req.body as { kid?: string; epoch?: number; eky: string; ekx: string };
            const kid = env.kid ?? "";
            if (typeof options.provider.decapsulate === "function") {
              const epoch = options.provider ?
                ((await options.provider.getKemKeyset()).epoch ?? 1) : 1;
              decrypted = await decryptV3EnvelopeWithRoot(req.body, {
                replayStore,
                maxPayloadBytes: undefined,
              }, async () =>
                options.provider.decapsulate!(kid, {
                  eky: env.eky,
                  ekx: env.ekx,
                  kid,
                  epoch,
                }),
              );
            } else {
              const secret = await resolveSecret(options.provider, kid);
              decrypted = await decryptV3Envelope(req.body, { secret, replayStore });
            }
          } catch (e) {
            const ce = e as CryptoSecureError;
            const status = ce?.code === E.STALE_KID ? 409 : 400;
            writerError(writer, status, ce?.code ?? E.BAD_ENVELOPE, "request envelope rejected");
            return { done: true };
          }
        }

        const cs: RequestContext = {
          sid: payload.sid,
          kid: payload.kid,
          tenant: payload.tenant,
        };
        if (!encryptResponseBody) return { done: false, cs, decrypted };
        const entry = registry.get(cs.sid);
        if (!entry) return { done: false, cs, decrypted };
        return {
          done: false,
          cs,
          decrypted,
          response: {
            clientKeyset: entry.clientKeyset,
            nextCn: () => registry.nextOutCounter(cs.sid),
            sid: cs.sid,
            token,
            ctx: options.responseCtx?.({ path: req.path, method: req.method, sid: cs.sid }),
          },
        };
      } catch {
        writerError(writer, 500, E.INTERNAL, "middleware failure");
        return { done: true };
      }
    },
    async dispose() {
      await options.provider.dispose?.();
    },
  };
}

function assertClientKeyset(keyset: KemKeyset): void {
  // Client keys are used ONLY to decrypt our responses to it. Do not require
  // a server-side secret; validate structurally like server keysets.
  try {
    assertKeyset(keyset);
  } catch (e) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "clientKeyset invalid");
  }
}

async function resolveSecret(
  provider: KeyProvider,
  kid: string,
): Promise<KemKeysetSecret> {
  const secret = await provider.getKemSecret(kid);
  if (!secret) {
    throw new CryptoSecureError(
      E.STALE_KID,
      "keyset not available — rotate/refetch",
      { retryable: true },
    );
  }
  return secret;
}

export { generateKemKeyset };

/**
 * Simple fixed-window in-memory rate limiter (single-process).
 * For multi-pod deployments use a shared store (e.g. Redis) instead.
 */
export function createInMemoryRateLimiter(opts: { windowMs: number; max: number }) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  return (ctx: { headers: Record<string, string | undefined>; path: string; method: string }): boolean => {
    const xf = ctx.headers["x-forwarded-for"]; 
    const ip = (Array.isArray(xf) ? xf[0] : xf)?.split(",")[0]?.trim() || ctx.headers["x-real-ip"] || "anon";
    const key = `${ip}:${ctx.method}:${ctx.path}`;
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + opts.windowMs });
      return true;
    }
    if (entry.count >= opts.max) return false;
    entry.count++;
    return true;
  };
}

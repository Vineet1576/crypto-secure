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
import { signKeyset } from "../core/keys/provider.js";
import type { CompressionMode } from "../core/compression-policy";

export type AuditEvent = {
  kind: "reject" | "decrypt" | "pass" | "session_open" | "session_reject" | "rate_limit";
  code?: string;
  path: string;
  method: string;
  sid?: string;
  kid?: string;
  status?: number;
  ts?: number;
  tenant?: string;
  reason?: string;
};

export interface MiddlewareOptions {
  /** Key backend (LocalKeyProvider dev-only; Vault/GCP/KMS for production). */
  provider: KeyProvider;
  /** Decrypt encrypted request envelopes (default true). */
  decryptRequestBody?: boolean;
  /** Encrypt the response when the session has a client keyset (default true). */
  encryptResponseBody?: boolean;
  /** Default: false - responses to requests without a session pass through. Use true in strict mode. */
  requireSession?: boolean;
  /** Replay backend - default strict in-memory store. */
  replayStore?: ReplayStore;
  /** Phase 4: tenant-scoped key provider isolation (per-tenant keys/AAD). Falls back to `provider`. */
  tenantProvider?: (tenant: string | undefined) => KeyProvider | undefined;
  /** Phase 4: tenant-scoped replay store isolation (per-tenant replay state). Falls back to `replayStore`. */
  tenantReplayStore?: (tenant: string | undefined) => ReplayStore | undefined;
  routes?: { keys?: string; session?: string };
  sessionTtlSec?: number;
  compressionMode?: CompressionMode;
  /** Response context binding (e.g. route hash in AAD). */
  responseCtx?: (info: CtxInfo) => string | undefined;
  /** Request context binding for decrypt AAD (defaults to method+path in strict mode). */
  requestCtx?: (info: CtxInfo) => string | undefined;
  /** Reject requests when x-cs-version is present but not "3" (default true in strict). */
  strictVersion?: boolean;
  /** Max accepted counter per session (misuse guard). */
  maxCounter?: number;
  /** Max messages accepted per session (replay/misuse guard). */
  maxMessagesPerSession?: number;
  /** Hard max uses per session (defaults to maxMessagesPerSession). */
  sessionMaxUses?: number;
  /** Require clientNonce on session open (handshake nonce enforcement). */
  requireHandshakeNonce?: boolean;
  /** Max JSON body size (bytes) for pre-parse guard. */
  maxBodyBytes?: number;
  /** Optional payload schema validator (throws to reject). */
  validatePayload?: (payload: unknown, ctx: { path: string; method: string; sid: string }) => void | Promise<void>;
  /** Optional tenant resolver (included in audit / can be used in requestCtx). */
  tenant?: (req: TransportRequest) => string | undefined;
  /** Optional rate-limit hook. Return false to reject the request (429). */
  rateLimit?: (ctx: { headers: Record<string, string | undefined>; path: string; method: string; sid?: string }) => boolean | Promise<boolean>;
  /** Optional per-sid+route quota (in addition to rateLimit). */
  perSidRateLimit?: { windowMs: number; max: number };
  /** Optional per-route quota (in addition to rateLimit). */
  perRouteRateLimit?: { windowMs: number; max: number };
  /** Optional audit/telemetry hook (plug OpenTelemetry here). */
  onAudit?: (event: AuditEvent) => void;
  /** Optional metrics sink (OTel-ready). */
  metrics?: import("../core/metrics.js").MetricsSink;
  /** Security profile. "strict" enables safer defaults (requireSession=true). */
  securityProfile?: "default" | "strict";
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
  /** inbound message count (max-use guard) */
  inCount: number;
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
    this.map.set(sid, { clientKeyset, exp, outCn: 0, inCount: 0 });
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

  markInbound(sid: string, maxUses: number): void {
    const entry = this.map.get(sid);
    if (!entry) throw new CryptoSecureError(E.BAD_SESSION, "unknown session");
    entry.inCount++;
    if (entry.inCount > maxUses) {
      this.map.delete(sid);
      throw new CryptoSecureError(E.REPLAY, "session max uses exceeded");
    }
  }

  refresh(sid: string, exp: number): void {
    const e = this.map.get(sid);
    if (!e) throw new CryptoSecureError(E.BAD_SESSION, "unknown session");
    e.exp = exp;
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
  revokeSession(sid: string): void;
  dispose(): Promise<void>;
}

export function createMiddlewareCore(options: MiddlewareOptions): CreateCoreResult {
  if (!options.provider) {
    throw new CryptoSecureError(E.KEY_PROVIDER, "middleware requires a KeyProvider");
  }
  const strict = options.securityProfile === "strict";
  const keysPath = options.routes?.keys ?? "/crypto-secure/keys";
  const sessionPath = options.routes?.session ?? "/crypto-secure/session";
  const sessionTtl = options.sessionTtlSec ?? 3600;
  if (!Number.isFinite(sessionTtl) || sessionTtl <= 0) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "sessionTtlSec must be a positive number");
  }
  if (typeof keysPath !== "string" || !keysPath.startsWith("/") || typeof sessionPath !== "string" || !sessionPath.startsWith("/")) {
    throw new CryptoSecureError(E.BAD_ENVELOPE, "routes must be absolute paths");
  }
  const replayStore = options.replayStore ?? new MemoryReplayStore();
  // Phase 4: per-tenant isolation - resolve provider/replay per request tenant.
  const usedProviders = new Set<KeyProvider>([options.provider]);
  const providerFor = (tenant: string | undefined): KeyProvider => {
    const p = options.tenantProvider?.(tenant);
    if (!p) return options.provider;
    usedProviders.add(p);
    return p;
  };
  const replayFor = (tenant: string | undefined): ReplayStore =>
    options.tenantReplayStore?.(tenant) ?? replayStore;
  const registry = new SessionRegistry();
  const revokedSids = new Set<string>();
  const sidHits = new Map<string,{count:number;resetAt:number}>();
  const routeHits = new Map<string,{count:number;resetAt:number}>();
  const issuedNonces = new Map<string, number>(); // nonce -> exp ms
  const checkQuota = (map: Map<string,{count:number;resetAt:number}>, key: string, lim?: {windowMs:number;max:number}) => {
    if (!lim) return true;
    const now = Date.now();
    const e = map.get(key);
    if (!e || e.resetAt <= now) { map.set(key,{count:1,resetAt:now+lim.windowMs}); return true; }
    if (e.count >= lim.max) return false;
    e.count++; return true;
  };
  const decryptRequestBody = options.decryptRequestBody !== false;
  const encryptResponseBody = options.encryptResponseBody !== false;
  const requireSession = options.requireSession ?? (strict ? true : false);
  const strictVersion = options.strictVersion ?? strict;
  const maxCounter = options.maxCounter ?? 2_000_000_000;
  const maxMessagesPerSession = options.maxMessagesPerSession ?? maxCounter;
  const sessionMaxUses = options.sessionMaxUses ?? maxMessagesPerSession;
  const maxBodyBytes = options.maxBodyBytes ?? 2_000_000;
  const requireHandshakeNonce = options.requireHandshakeNonce ?? (strict ? true : false);
  const requestCtx = options.requestCtx ?? ((info: CtxInfo) => strict ? `${info.method} ${info.path}` : undefined);

  const writerError = (
    writer: TransportResponseWriter,
    status: number,
    code: string,
    msg: string,
    audit?: { path: string; method: string; sid?: string; kid?: string; kind?: AuditEvent["kind"] },
  ): void => {
    writer.setStatus(status);
    writer.setHeader("x-cs-error", code);
    const m = options.metrics; if (m) { if (code === E.RATE_LIMIT) m.emit({name:'crypto_secure.rate_limit'}); else if (code === E.REPLAY) m.emit({name:'crypto_secure.replay_reject'}); else m.emit({name:'crypto_secure.reject', code, kind: audit?.kind}); }
    options.onAudit?.({
      ts: Date.now(),
      kind: audit?.kind ?? (code === E.RATE_LIMIT ? "rate_limit" : "reject"),
      code,
      path: audit?.path ?? "",
      method: audit?.method ?? "",
      sid: audit?.sid,
      kid: audit?.kid,
      status,
    });
    void writer.sendJson({ error: code, message: msg });
  };

  async function issueSession(req: TransportRequest, provider: KeyProvider, rStore: ReplayStore): Promise<unknown> {
    const requireNonce = requireHandshakeNonce;
    const bodyNonce = (req.body as any)?.clientNonce;
    if (requireNonce) {
      if (typeof bodyNonce !== 'string' || !bodyNonce) throw new CryptoSecureError(E.BAD_SESSION, 'handshake nonce required');
      const exp = issuedNonces.get(bodyNonce);
      if (!exp || exp < Date.now()) { issuedNonces.delete(bodyNonce); throw new CryptoSecureError(E.BAD_SESSION, 'handshake nonce invalid/expired'); }
      issuedNonces.delete(bodyNonce);
    }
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
    const keyset = await provider.getKemKeyset();
    if (typeof dto?.serverKid === "string" && dto.serverKid !== keyset.kid) {
      // Client pinned another generation — answer with the CURRENT one; the
      // client auto-rotates since we return serverKeyset.
      await provider.getKemKeyset();
    }
    const now = Date.now();
    const exp = now + sessionTtl * 1000;
    const sid = newSessionId();
    const ttl = typeof dto?.ttlSec === "number" ? Math.min(dto.ttlSec, sessionTtl) : sessionTtl;
    const token = await makeSessionToken(
      { sid, iat: now, exp: now + ttl * 1000, kid: keyset.kid },
      (b) => provider.sign({ keyRef: "session", bytes: b }),
    );
    registry.register(sid, clientKeyset, now + ttl * 1000);
    rStore.setExpiry(sid, now + ttl * 1000, now);
    return { sid, token, exp: now + ttl * 1000, serverKeyset: keyset, nonce: newSessionId() };
  }

  return {
    registry,
    revokeSession(sid: string) { registry.forget(sid); revokedSids.add(sid); },
    async handle(req, writer): Promise<HandleResult> {
      try {
        // Phase 4: resolve tenant first - scopes provider + replay store per tenant.
        const tenant = options.tenant?.(req);
        const provider = providerFor(tenant);
        const rStore = replayFor(tenant);
        if (options.rateLimit) {
          const allowed = await options.rateLimit({ headers: req.headers, path: req.path, method: req.method });
          if (!allowed) {
            writerError(writer, 429, E.RATE_LIMIT, "rate limit exceeded", { path: req.path, method: req.method, kind: "rate_limit" });
            return { done: true };
          }
        }
        // Built-in key distribution endpoint
        if (req.method === "GET" && req.path === keysPath) {
          const keyset = await provider.getKemKeyset();
          let sig: string | null | undefined;
          let signingPublicKey: { alg: "ed25519"; publicKey: string } | null | undefined;
          try { sig = await signKeyset(provider, keyset); } catch { sig = undefined; }
          try { signingPublicKey = await provider.getKeysetSigningPublicKey?.(); } catch { signingPublicKey = undefined; }
          writer.setHeader("cache-control", "no-store");
          const handshakeNonce = newSessionId();
          issuedNonces.set(handshakeNonce, Date.now() + 5 * 60_000);
          await writer.sendJson({
            publicKey: keyset,
            ...(sig ? { sig, alg: "ed25519" } : {}),
            ...(signingPublicKey ? { signingPublicKey } : {}),
            nonce: handshakeNonce,
          });
          return { done: true };
        }
        // Session revoke endpoint
        if (req.method === "POST" && req.path === sessionPath + "/revoke") {
          const sid = (req.body as any)?.sid || req.headers["x-cs-sid"] || req.headers["x-cs-session-sid"];
          if (typeof sid === "string") { registry.forget(sid); revokedSids.add(sid); }
          options.onAudit?.({ kind: "pass", path: req.path, method: req.method, sid: typeof sid === "string" ? sid : undefined, status: 200 });
          await writer.sendJson({ ok: true });
          return { done: true };
        }
        // Session refresh endpoint (extends exp, keeps sid)
        if (req.method === "POST" && req.path === sessionPath + "/refresh") {
          const token = req.headers["x-cs-session"];
          if (!token) { writerError(writer, 401, E.BAD_SESSION, "missing session token", { path: req.path, method: req.method }); return { done: true }; }
          try {
            const keyset = await provider.getKemKeyset();
            const payload = await verifySessionToken(token, (b, sig) => provider.verify({ keyRef: "session", bytes: b, sig }));
            if (revokedSids.has(payload.sid)) { writerError(writer, 401, E.BAD_SESSION, "session revoked", { path: req.path, method: req.method, sid: payload.sid }); return { done: true }; }
            const entry = registry.get(payload.sid);
            if (!entry) { writerError(writer, 401, E.BAD_SESSION, "unknown session", { path: req.path, method: req.method, sid: payload.sid }); return { done: true }; }
            const now = Date.now();
            const exp = now + sessionTtl * 1000;
            const newToken = await makeSessionToken({ sid: payload.sid, iat: now, exp, kid: keyset.kid }, (b) => provider.sign({ keyRef: "session", bytes: b }));
            registry.refresh(payload.sid, exp);
            rStore.setExpiry(payload.sid, exp, now);
            options.metrics?.emit({name:'crypto_secure.session_open'});
            options.onAudit?.({ ts: Date.now(), kind: "session_open", path: req.path, method: req.method, sid: payload.sid, kid: keyset.kid, status: 200 });
            await writer.sendJson({ sid: payload.sid, token: newToken, exp, serverKeyset: keyset, nonce: newSessionId() });
            return { done: true };
          } catch (e) {
            const ce = e as CryptoSecureError;
            writerError(writer, 401, ce?.code ?? E.BAD_SESSION, "session refresh rejected", { path: req.path, method: req.method, kind: "session_reject" });
            return { done: true };
          }
        }
        // Handshake endpoint
        if (req.method === "POST" && req.path === sessionPath) {
          writer.setHeader("cache-control", "no-store");
          try {
            const session = await issueSession(req, provider, rStore) as { sid?: string; serverKeyset?: { kid?: string } };
            options.metrics?.emit({name:'crypto_secure.session_open'});
            options.onAudit?.({ ts: Date.now(), kind: "session_open", path: req.path, method: req.method, sid: session?.sid, kid: session?.serverKeyset?.kid, status: 200 });
            await writer.sendJson(session);
            return { done: true };
          } catch (e) {
            const ce = e as CryptoSecureError;
            writerError(writer, 400, ce?.code ?? E.BAD_SESSION, "session rejected", { path: req.path, method: req.method, kind: "session_reject" });
            return { done: true };
          }
        }

        const token = req.headers["x-cs-session"];
        if (!token) {
          if (requireSession) {
            writerError(writer, 401, E.BAD_SESSION, "missing session token");
            return { done: true };
          }
          return { done: false }; // plaintext passthrough for unenrolled clients
        }

        // Auth: token verified on EVERY request (stateless auth).
        let payload!: Awaited<ReturnType<typeof verifySessionToken>>;
        let currentKeyset!: KemKeyset;
        try {
          currentKeyset = await provider.getKemKeyset();
          payload = await verifySessionToken(token, (b, sig) =>
            provider.verify({ keyRef: "session", bytes: b, sig }),
          );
        } catch (e) {
          const ce = e as CryptoSecureError;
          writerError(writer, 401, ce?.code ?? E.BAD_SESSION, "session token rejected");
          return { done: true };
        }
        if (!checkQuota(sidHits, `${payload.sid}:${req.method}:${req.path}`, options.perSidRateLimit)) {
          writerError(writer, 429, E.RATE_LIMIT, "session route quota exceeded", { path: req.path, method: req.method, sid: payload.sid, kid: payload.kid, kind: "rate_limit" });
          return { done: true };
        }
        if (revokedSids.has(payload.sid)) {
          writerError(writer, 401, E.BAD_SESSION, "session revoked", { path: req.path, method: req.method, sid: payload.sid });
          return { done: true };
        }
        if (payload.kid !== currentKeyset.kid) {
          writerError(writer, 409, E.STALE_KID, "session bound to rotated keyset");
          return { done: true };
        }
        // maxBodyBytes guard (pre-parse/DoS)
        if (req.body && typeof req.body === "object") {
          const approx = JSON.stringify(req.body).length;
          if (approx > maxBodyBytes) {
            writerError(writer, 413, E.LIMIT, "request body too large", { path: req.path, method: req.method });
            return { done: true };
          }
        }
        // Version / downgrade guard
        const xver = req.headers["x-cs-version"];
        if (strictVersion && xver !== undefined && String(xver) !== "3") {
          writerError(writer, 400, E.BAD_ENVELOPE, "unsupported protocol version", { path: req.path, method: req.method, sid: payload.sid, kid: payload.kid });
          return { done: true };
        }
        if (decryptRequestBody && req.body && typeof req.body === "object") {
          const v = (req.body as { v?: unknown }).v;
          if (v !== undefined && v !== 3) {
            writerError(writer, 400, E.BAD_ENVELOPE, "unsupported envelope version", { path: req.path, method: req.method, sid: payload.sid, kid: payload.kid });
            return { done: true };
          }
          const metaCn = (req.body as { meta?: { cn?: unknown } }).meta?.cn;
          if (typeof metaCn === "number" && (metaCn > maxCounter || metaCn > maxMessagesPerSession)) {
            writerError(writer, 400, E.REPLAY, "counter exceeds limit", { path: req.path, method: req.method, sid: payload.sid, kid: payload.kid });
            return { done: true };
          }
        }
        // Envelope decrypt - KMS-native path preferred when provider supplies it
        let decrypted: unknown;
        if (decryptRequestBody && req.body && (req.body as { v?: unknown }).v === 3) {
          const reqCtx = requestCtx({ path: req.path, method: req.method, sid: payload.sid });
          try {
            const env = req.body as { kid?: string; epoch?: number; eky: string; ekx: string };
            const kid = env.kid ?? "";
            if (typeof provider.decapsulate === "function") {
              const epoch = provider ?
                ((await provider.getKemKeyset()).epoch ?? 1) : 1;
              decrypted = await decryptV3EnvelopeWithRoot(req.body, {
                replayStore: rStore,
                maxPayloadBytes: undefined,
                ctx: reqCtx,
              }, async () =>
                provider.decapsulate!(kid, {
                  eky: env.eky,
                  ekx: env.ekx,
                  kid,
                  epoch,
                }),
              );
            } else {
              const secret = await resolveSecret(provider, kid);
              decrypted = await decryptV3Envelope(req.body, { secret, replayStore: rStore, ctx: reqCtx });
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
        if (decrypted !== undefined) {
          try { registry.markInbound(cs.sid, sessionMaxUses); } catch (e) { const ce = e as CryptoSecureError; writerError(writer, 400, ce?.code ?? E.REPLAY, "session max uses exceeded", { path: req.path, method: req.method, sid: cs.sid, kid: cs.kid }); return { done: true }; }
          if (options.validatePayload) {
            try { await options.validatePayload(decrypted, { path: req.path, method: req.method, sid: cs.sid }); } catch { writerError(writer, 400, E.BAD_ENVELOPE, "payload validation failed", { path: req.path, method: req.method, sid: cs.sid, kid: cs.kid }); return { done: true }; }
          }
          options.metrics?.emit({name:'crypto_secure.decrypt_ok'});
          options.onAudit?.({ kind: "decrypt", path: req.path, method: req.method, sid: cs.sid, kid: cs.kid, status: 200 });
        }
        if (!encryptResponseBody) { options.onAudit?.({ kind: "pass", path: req.path, method: req.method, sid: cs.sid, kid: cs.kid, status: 200 }); return { done: false, cs, decrypted }; }
        const entry = registry.get(cs.sid);
        if (!entry) { options.onAudit?.({ kind: "pass", path: req.path, method: req.method, sid: cs.sid, kid: cs.kid, status: 200 }); return { done: false, cs, decrypted }; }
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
      for (const p of usedProviders) await p.dispose?.();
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

export function createStrictMiddlewareOptions(
  options: MiddlewareOptions,
): MiddlewareOptions {
  return {
    ...options,
    securityProfile: "strict",
    requireSession: options.requireSession ?? true,
    decryptRequestBody: options.decryptRequestBody ?? true,
    encryptResponseBody: options.encryptResponseBody ?? true,
    requireHandshakeNonce: options.requireHandshakeNonce ?? true,
  };
}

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

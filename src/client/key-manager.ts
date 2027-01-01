/**
 * crypto-secure v3 — automated client key & session management.
 *
 * Replaces manual Axios configuration from v2 with a self-orchestrating
 * layer that:
 *   1. fetches + validates the server KEM keyset (rotation-aware, TOFU pin)
 *   2. opens a session (gets `sid` + signed token) using the client KEM keys
 *   3. owns the strictly-monotonic counters for both directions
 *   4. transparently re-handshakes on E_STALE_KID / E_BAD_SESSION
 *
 * Transport-agnostic: pass any `fetchFn` (global fetch, supertest wrapper,
 * Axios shim) — the library itself makes no HTTP calls of its own.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  E,
  CryptoSecureError,
  MemoryReplayStore,
  verifySessionToken,
  newSessionId,
  type ReplayStore,
  type SessionTokenPayload,
} from "../core/index.js";
import {
  assertKeyset,
  type KemKeyset,
  type KemKeysetSecret,
} from "../core/kem/hybrid-kem";
import {
  encryptV3EnvelopeBrowser,
  decryptV3EnvelopeBrowser,
  generateClientKemKeys,
  type BrowserEncryptOptions,
} from "./browser-kem";

export interface FetchLike {
  (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }): Promise<{
    ok: boolean;
    status: number;
    json(): Promise<unknown>;
    text(): Promise<string>;
  }>;
}

export interface PinStore {
  get(key: string): Promise<string | null> | string | null;
  set(key: string, value: string): Promise<void> | void;
}

export interface KeyManagerOptions {
  fetchFn: FetchLike;
  /** Base URL, e.g. "https://api.example.com" (no trailing slash). */
  baseUrl?: string;
  keysPath?: string;
  sessionPath?: string;
  /** Re-handshake automatically on stale key/session errors. */
  autoRehandshake?: boolean;
  /** TLS-fingerprint pinning of the first keyset observed (TOFU). */
  pinning?: "none" | "tofu";
  /** Optional persistence for TOFU pin (default: in-memory). */
  pinStore?: PinStore;
  /** Pin store key (default: baseUrl+keysPath). */
  pinKey?: string;
  /** Request context bound into AAD (must match server). */
  requestCtx?: (info: { method: string; path: string }) => string | undefined;
  /** Force fresh keyset fetch instead of trusting cache. */
  forceRefresh?: boolean;
  compressionMode?: BrowserEncryptOptions["compressionMode"];
  /** Session TTL hint honored by the server (seconds). */
  sessionTtlSec?: number;
}

interface SessionState {
  payload: SessionTokenPayload;
  token: string;
  /** server sees our client keyset kid at issuance */
  clientKid: string;
}

export class SecureClient {
  private opts: Required<Pick<KeyManagerOptions, "autoRehandshake">> & KeyManagerOptions;
  private serverKeyset: KemKeyset | null = null;
  private serverPin: string | null = null;
  private serverSigningPublicKey: string | null = null;
  private handshakeNonce: string | null = null;
  private client: ReturnType<typeof generateClientKemKeys> | null = null;
  private session: SessionState | null = null;
  /** Response-direction replay store (server → client counters). */
  private responseStore: ReplayStore = new MemoryReplayStore();
  /** Monotonic OUTBOUND counter (client → server). */
  private outCn = 0;

  constructor(opts: KeyManagerOptions) {
    this.opts = { autoRehandshake: true, ...opts };
    if (typeof this.opts.fetchFn !== "function") {
      throw new CryptoSecureError(E.INTERNAL, "SecureClient requires fetchFn");
    }
  }

  // ─── handshake ────────────────────────────────────────────────────────────

  /** Fetch + validate + optionally pin the server keyset. */
  async refreshKeyset(): Promise<KemKeyset> {
    const url = `${this.opts.baseUrl ?? ""}${this.opts.keysPath ?? "/crypto-secure/keys"}`;
    const res = await this.opts.fetchFn(`${url}${this.opts.forceRefresh ? "?fresh=1" : ""}`);
    if (!res.ok) {
      throw new CryptoSecureError(E.KEY_PROVIDER, `keyset fetch failed (${res.status})`, {
        retryable: true,
      });
    }
    const raw = (await res.json()) as { publicKey?: KemKeyset; sig?: string; alg?: string; signingPublicKey?: { alg: string; publicKey: string } } | KemKeyset;
    const keyset = (raw && typeof raw === "object" && "publicKey" in (raw as any)
      ? (raw as { publicKey: KemKeyset }).publicKey
      : raw) as KemKeyset;
    assertKeyset(keyset);
    const sig = (raw as any)?.sig as string | undefined;
    const signingPublicKey = (raw as any)?.signingPublicKey as { alg: string; publicKey: string } | undefined;
    let sigValid = false;
    if (sig && signingPublicKey?.alg === "ed25519" && typeof signingPublicKey.publicKey === "string") {
      sigValid = verifyKeysetSigEd25519(keyset, sig, signingPublicKey.publicKey);
      if (!sigValid) {
        throw new CryptoSecureError(E.KEYSET_PIN, "server keyset signature invalid");
      }
    }
    const fp = keysetFingerprintOf(keyset);
    const pinKey = this.opts.pinKey ?? `pin:${this.opts.baseUrl ?? ""}${this.opts.keysPath ?? "/crypto-secure/keys"}`;
    if (this.opts.pinning === "tofu") {
      if (this.serverPin === null && this.opts.pinStore) {
        const stored = await this.opts.pinStore.get(pinKey);
        if (stored) {
          try { const parsed = JSON.parse(stored) as { fp?: string; pub?: string | null }; this.serverPin = parsed.fp ?? stored; this.serverSigningPublicKey = parsed.pub ?? null; }
          catch { this.serverPin = stored; }
        }
      }
      if (this.serverPin === null) {
        this.serverPin = fp;
        this.serverSigningPublicKey = signingPublicKey?.publicKey ?? null;
        if (this.opts.pinStore) await this.opts.pinStore.set(pinKey, JSON.stringify({ fp: this.serverPin, pub: this.serverSigningPublicKey }));
      } else if (this.serverPin !== fp) {
        // Keyset changed: require a valid signature from a known/new signing key.
        const trustedPub = this.serverSigningPublicKey ?? signingPublicKey?.publicKey ?? null;
        const verified = !!(sig && trustedPub && verifyKeysetSigEd25519(keyset, sig, trustedPub));
        if (!verified) {
          throw new CryptoSecureError(
            E.KEYSET_PIN,
            "server keyset changed under TOFU pinning - verified rotation required",
          );
        }
        this.serverPin = fp;
        if (signingPublicKey?.publicKey) this.serverSigningPublicKey = signingPublicKey.publicKey;
        if (this.opts.pinStore) await this.opts.pinStore.set(pinKey, JSON.stringify({ fp: this.serverPin, pub: this.serverSigningPublicKey }));
      }
    } else if (sig && !sigValid) {
      throw new CryptoSecureError(E.KEYSET_PIN, "server keyset signature invalid");
    }
    this.handshakeNonce = typeof (raw as any)?.nonce === 'string' ? (raw as any).nonce : null;
    this.serverKeyset = keyset;
    return keyset;
  }
  /** Full handshake: keyset → client keys → session token. */
  async openSession(): Promise<void> {
    if (!this.serverKeyset || this.opts.forceRefresh) await this.refreshKeyset();
    if (this.client) this.client.dispose();
    this.client = generateClientKemKeys();
    this.responseStore = new MemoryReplayStore();
    this.outCn = 0;
    const url = `${this.opts.baseUrl ?? ""}${this.opts.sessionPath ?? "/crypto-secure/session"}`;
    const res = await this.opts.fetchFn(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        clientKeyset: this.client.keyset,
        serverKid: this.serverKeyset!.kid,
        ttlSec: this.opts.sessionTtlSec,
        ...(this.handshakeNonce ? { clientNonce: this.handshakeNonce } : {}),
      }),
    });
    if (!res.ok) {
      throw new CryptoSecureError(E.BAD_SESSION, `session open failed (${res.status})`, {
        retryable: true,
      });
    }
    const dto = (await res.json()) as {
      sid: string;
      token: string;
      serverKeyset: KemKeyset;
      exp: number;
    };
    if (
      typeof dto.sid !== "string" ||
      typeof dto.token !== "string" ||
      !dto.serverKeyset
    ) {
      throw new CryptoSecureError(E.BAD_SESSION, "session response invalid");
    }
    // Trust keyset handed back with the session (it's newer than /keys cache).
    this.serverKeyset = dto.serverKeyset;
    this.session = {
      payload: { sid: dto.sid, iat: Date.now(), exp: dto.exp ?? 0, kid: dto.serverKeyset.kid },
      token: dto.token,
      clientKid: this.client.keyset.kid,
    };
    // Response-direction replay tracking starts bound to this sid window.
    this.responseStore = new MemoryReplayStore();
    this.responseStore.setExpiry(dto.sid, this.session.payload.exp, Date.now());
  }

  private async ensureSession(): Promise<SessionState> {
    if (this.session && this.session.payload.exp > Date.now()) return this.session;
    await this.openSession();
    if (!this.session) throw new CryptoSecureError(E.BAD_SESSION, "session open failed");
    return this.session;
  }

  // ─── encrypt/decrypt ops ─────────────────────────────────────────────────

  /** Current outbound counter — caller passes as `cn`. */
  get counter(): number {
    return this.outCn;
  }

  /**
   * Encrypt an outbound payload. Modifies state: counter++ per envelope.
   */
  async encryptRequest(
    payload: unknown,
    opts?: { ctx?: string },
  ): Promise<{ envelope: unknown; headers: Record<string, string> }> {
    if (!this.session && !this.opts.autoRehandshake) {
      throw new CryptoSecureError(E.BAD_SESSION, "no session — call openSession()");
    }
    const session = await this.ensureSession();
    if (!this.serverKeyset) await this.refreshKeyset();
    const cn = ++this.outCn;
    const envelope = await encryptV3EnvelopeBrowser(payload, {
      keyset: this.serverKeyset!,
      sid: session.payload.sid,
      cn,
      ctx: opts?.ctx,
      compressionMode: this.opts.compressionMode,
    });
    const headers: Record<string, string> = {
      "x-cs-session": session.token,
      "x-cs-version": "3",
    };
    return { envelope, headers };
  }

  /** Decrypt a server response envelope. Enforces response counters. */
  async decryptResponse(raw: unknown, opts?: { ctx?: string }): Promise<unknown> {
    if (!this.client) throw new CryptoSecureError(E.BAD_SESSION, "client keys missing");
    // Response-direction counter check (server's replies must be monotonic).
    const meta = (raw as { meta?: { sid?: string; cn?: number } })?.meta;
    if (meta && typeof meta.cn === "number" && typeof meta.sid === "string") {
      if (this.session && meta.sid !== this.session.payload.sid) {
        throw new CryptoSecureError(E.REPLAY, "response sid mismatch");
      }
      const fresh = this.responseStore.checkAndAdvance(meta.sid, meta.cn, Date.now());
      if (!fresh) throw new CryptoSecureError(E.REPLAY, "response replayed");
    }
    return decryptV3EnvelopeBrowser(raw, {
      secret: this.client.secret,
      ctx: opts?.ctx,
    });
  }

  /** Drop local session/key state (keyset pin retained per pinning policy). */
  reset(keepClientKeys = false): void {
    this.session = null;
    if (!keepClientKeys && this.client) {
      this.client.dispose();
      this.client = null;
    }
    this.outCn = 0;
  }

  /**
   * One-shot encrypted JSON round-trip:
   *   ensureSession → encrypt → fetch → decrypt (auto re-handshake once).
   */
  async sendSecure(
    path: string,
    payload: unknown,
    opts?: {
      ctx?: string;
      method?: string;
      extraHeaders?: Record<string, string>;
    },
  ): Promise<unknown> {
    const method = opts?.method ?? "POST";
    for (let attempt = 0; attempt < 2; attempt++) {
      await this.ensureSession();
      const ctx = opts?.ctx ?? this.opts.requestCtx?.({ method, path });
      const { envelope, headers } = await this.encryptRequest(payload, { ctx });
      const res = await this.opts.fetchFn(`${this.opts.baseUrl ?? ""}${path}`, {
        method,
        headers: { ...opts?.extraHeaders, ...headers, "content-type": "application/json" },
        body: JSON.stringify(envelope),
      });
      let json: unknown;
      try {
        json = await res.json();
      } catch {
        throw new CryptoSecureError(E.BAD_ENVELOPE, "response not json");
      }
      if (!res.ok) {
        const code = (json as { error?: string })?.error;
        const stale = code === E.STALE_KID || code === E.BAD_SESSION;
        if (stale && this.opts.autoRehandshake) {
          this.reset(false);
          if (code === E.STALE_KID) await this.refreshKeyset();
          await this.openSession();
          continue;
        }
        throw new CryptoSecureError(E.INTERNAL, `request failed (${res.status})`, {
          retryable: stale,
        });
      }
      if ((json as { v?: unknown })?.v === 3) {
        return this.decryptResponse(json, { ctx: opts?.ctx });
      }
      return json; // plaintext passthrough
    }
    throw new CryptoSecureError(E.BAD_SESSION, "re-handshake did not resolve", {
      retryable: true,
    });
  }

  get stateSummary(): { hasSession: boolean; counter: number; kid: string | null } {
    return {
      hasSession: this.session !== null && this.session.payload.exp > Date.now(),
      counter: this.outCn,
      kid: this.serverKeyset?.kid ?? null,
    };
  }
}

/** TODO(Phase 3): full fingerprint wiring — quota-safe local copy for now. */

function keysetSigningBytes(keyset: KemKeyset): Uint8Array {
  const canon = JSON.stringify({
    v: keyset.v,
    kid: keyset.kid,
    epoch: keyset.epoch,
    mlkem: keyset.mlkem,
    x25519: keyset.x25519,
    expiresAt: keyset.expiresAt ?? 0,
  });
  return new TextEncoder().encode("crypto-secure-v3/keyset/v1\n" + canon);
}

function b64uDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function verifyKeysetSigEd25519(keyset: KemKeyset, sigB64u: string, publicKeyB64u: string): boolean {
  try {
    return ed25519.verify(b64uDecode(sigB64u), keysetSigningBytes(keyset), b64uDecode(publicKeyB64u));
  } catch {
    return false;
  }
}

function keysetFingerprintOf(keyset: KemKeyset): string {
  return `${keyset.kid}:${keyset.epoch}:${keyset.mlkem.slice(0, 24)}:${keyset.x25519.slice(0, 24)}`;
}

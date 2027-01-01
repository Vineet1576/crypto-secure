/**
 * Edge Shield - app-layer companion for recon/scanner probes.
 * Blocks common sensitive-path probes (.env, .git, config leaks) and applies
 * simple IP rate limiting + honeypot logging. Primary defense is still WAF/server config.
 */
import { createInMemoryRateLimiter } from "./core.js";

type AuditKind = "blocked_path" | "honeypot" | "rate_limit" | "temp_ban" | "scan_detected";

export interface EdgeShieldOptions {
  /** Paths/prefixes to block (case-insensitive). */
  blockedPaths?: string[];
  /** Return status for blocked paths (default 404 to avoid leaking existence). */
  blockStatus?: 403 | 404;
  /** Simple per-IP rate limit. */
  rateLimit?: { windowMs: number; max: number } | false;
  /** Honeypot paths that should always be blocked and audited. */
  honeypots?: string[];
  /** Temp-ban after repeated suspicious hits. */
  tempBan?: { threshold: number; windowMs: number; banMs: number } | false;
  /** Audit callback. */
  onAudit?: (event: { kind: AuditKind; path: string; method: string; ip?: string; score?: number }) => void;
}

const DEFAULT_BLOCKED = [
  "/.env", "/.git", "/.svn", "/.hg", "/.DS_Store",
  "/wp-admin", "/wp-login.php", "/xmlrpc.php", "/wp-content", "/wp-includes",
  "/config.json", "/config.js", "/appsettings.json", "/docker-compose.yml", "/docker-compose.yaml",
  "/server-status", "/actuator", "/phpinfo.php", "/.aws", "/.npmrc",
];

function getIp(headers: Record<string, string | string[] | undefined>): string {
  const xf = headers["x-forwarded-for"];
  const v = Array.isArray(xf) ? xf[0] : xf;
  return (v?.split(",")[0]?.trim() || (headers["x-real-ip"] as string) || "anon");
}

function matches(path: string, patterns: string[]): boolean {
  const p = path.toLowerCase();
  return patterns.some((pat) => {
    const x = pat.toLowerCase();
    return p === x || p.startsWith(x.endsWith("/") ? x : x + "/") || p.startsWith(x);
  });
}

export function createEdgeShield(options: EdgeShieldOptions = {}) {
  const blocked = options.blockedPaths ?? DEFAULT_BLOCKED;
  const honeypots = options.honeypots ?? ["/admin/login", "/.env.bak", "/backup.zip", "/wp-login.php", "/.git/config"];
  const blockStatus = options.blockStatus ?? 404;
  const limiter = options.rateLimit === false ? null : createInMemoryRateLimiter(options.rateLimit ?? { windowMs: 60_000, max: 300 });
  const banCfg = options.tempBan === false ? null : (options.tempBan ?? { threshold: 8, windowMs: 10 * 60_000, banMs: 30 * 60_000 });
  const strikes = new Map<string, { count: number; resetAt: number }>();
  const bans = new Map<string, number>();

  function noteStrike(ip: string, path: string, method: string) {
    if (!banCfg) return;
    const now = Date.now();
    const e = strikes.get(ip);
    if (!e || e.resetAt <= now) strikes.set(ip, { count: 1, resetAt: now + banCfg.windowMs });
    else e.count++;
    const count = strikes.get(ip)!.count;
    if (count >= banCfg.threshold) {
      bans.set(ip, now + banCfg.banMs);
      strikes.delete(ip);
      options.onAudit?.({ kind: "temp_ban", path, method, ip, score: count });
    } else if (count === Math.ceil(banCfg.threshold / 2)) {
      options.onAudit?.({ kind: "scan_detected", path, method, ip, score: count });
    }
  }

  return function edgeShield(req: any, res: any, next: any) {
    const path = String(req.path || req.url || "/");
    const method = String(req.method || "GET").toUpperCase();
    const headers = (req.headers ?? {}) as Record<string, string | string[] | undefined>;
    const ip = getIp(headers);
    const now = Date.now();

    const banUntil = bans.get(ip);
    if (banUntil && banUntil > now) {
      options.onAudit?.({ kind: "temp_ban", path, method, ip });
      res.status?.(429);
      res.setHeader?.("retry-after", String(Math.ceil((banUntil - now) / 1000)));
      return res.json?.({ error: "E_RATE_LIMIT", message: "rate limit exceeded" }) ?? res.end?.();
    } else if (banUntil) {
      bans.delete(ip);
    }

    if (limiter) {
      const allowed = (limiter as any)({ headers: req.headers ?? {}, path, method });
      if (!allowed) {
        noteStrike(ip, path, method);
        options.onAudit?.({ kind: "rate_limit", path, method, ip });
        res.status?.(429);
        return res.json?.({ error: "E_RATE_LIMIT", message: "rate limit exceeded" }) ?? res.end?.();
      }
    }

    if (matches(path, honeypots)) {
      noteStrike(ip, path, method);
      options.onAudit?.({ kind: "honeypot", path, method, ip });
      res.status?.(blockStatus);
      return res.json?.({ error: "NOT_FOUND", message: "not found" }) ?? res.end?.();
    }
    if (matches(path, blocked)) {
      noteStrike(ip, path, method);
      options.onAudit?.({ kind: "blocked_path", path, method, ip });
      res.status?.(blockStatus);
      return res.json?.({ error: "NOT_FOUND", message: "not found" }) ?? res.end?.();
    }
    return next?.();
  };
}

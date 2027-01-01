/**
 * Edge Shield - app-layer companion for recon/scanner probes.
 * Blocks common sensitive-path probes (.env, .git, config leaks) and applies
 * simple IP rate limiting + honeypot logging. Primary defense is still WAF/server config.
 */
import { createInMemoryRateLimiter } from "./core.js";

export interface EdgeShieldOptions {
  /** Paths/prefixes to block (case-insensitive). */
  blockedPaths?: string[];
  /** Return status for blocked paths (default 404 to avoid leaking existence). */
  blockStatus?: 403 | 404;
  /** Simple per-IP rate limit. */
  rateLimit?: { windowMs: number; max: number } | false;
  /** Honeypot paths that should always be blocked and audited. */
  honeypots?: string[];
  /** Audit callback. */
  onAudit?: (event: { kind: "blocked_path" | "honeypot" | "rate_limit"; path: string; method: string; ip?: string }) => void;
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
  const honeypots = options.honeypots ?? ["/admin/login", "/.env.bak", "/backup.zip"];
  const blockStatus = options.blockStatus ?? 404;
  const limiter = options.rateLimit === false ? null : createInMemoryRateLimiter(options.rateLimit ?? { windowMs: 60_000, max: 300 });

  return function edgeShield(req: any, res: any, next: any) {
    const path = String(req.path || req.url || "/");
    const method = String(req.method || "GET").toUpperCase();
    const headers = (req.headers ?? {}) as Record<string, string | string[] | undefined>;
    const ip = getIp(headers);

    if (limiter) {
      const allowed = (limiter as any)({ headers: req.headers ?? {}, path, method });
      if (!allowed) {
        options.onAudit?.({ kind: "rate_limit", path, method, ip });
        res.status?.(429);
        return res.json?.({ error: "E_RATE_LIMIT", message: "rate limit exceeded" }) ?? res.end?.();
      }
    }

    if (matches(path, honeypots)) {
      options.onAudit?.({ kind: "honeypot", path, method, ip });
      res.status?.(blockStatus);
      return res.json?.({ error: "NOT_FOUND", message: "not found" }) ?? res.end?.();
    }
    if (matches(path, blocked)) {
      options.onAudit?.({ kind: "blocked_path", path, method, ip });
      res.status?.(blockStatus);
      return res.json?.({ error: "NOT_FOUND", message: "not found" }) ?? res.end?.();
    }
    return next?.();
  };
}

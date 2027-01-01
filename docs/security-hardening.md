# Security Hardening (crypto-secure v3)

This library protects **encrypted API payloads** (confidentiality, integrity, replay on v3 endpoints). It does **not** replace server/WAF hardening.

## 1) Block recon/scanner probes (primary defense: WAF/server)

Block common secret/config probe paths (`.env`, `.git`, backups, admin scanners).

### Nginx

```nginx
location ~* (^|/)\.(env|git|svn|hg|DS_Store) { return 404; }
location ~* \.(bak|sql|sqlite|db|log|pem|key)$ { return 404; }
location ~* ^/(wp-admin|wp-login\.php|xmlrpc\.php|phpmyadmin|actuator) { return 404; }

# Basic rate limit
limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
location /api/ {
  limit_req zone=api burst=30 nodelay;
  proxy_pass http://app;
}
```

### Caddy

```caddy
@probes path_regexp probes (?i)(^/\.env|^/\.git|\.bak$|\.sql$|wp-admin|xmlrpc\.php)
respond @probes 404
```

## 2) App-layer companion (Edge Shield)

```ts
import express from "express";
import { createEdgeShield } from "crypto-secure/v3/server";

const app = express();
app.use(createEdgeShield({
  blockStatus: 404,
  onAudit: (e) => console.log("[edge-shield]", e),
}));
```

## 3) crypto-secure strict mode

```ts
import { createExpressMiddleware, createStrictMiddlewareOptions, createInMemoryRateLimiter } from "crypto-secure/v3/server";

app.use(createExpressMiddleware(createStrictMiddlewareOptions({
  provider,
  rateLimit: createInMemoryRateLimiter({ windowMs: 60_000, max: 100 }),
  requestCtx: ({ method, path }) => `${method} ${path}`, // must match client
})).middleware);
```

## 4) Operational checklist

- Never serve `.git`/`.env`/backups from web root.
- Rotate leaked secrets immediately (assume scanned secrets are compromised).
- Use TLS everywhere; keep KMS/Vault credentials out of source.
- Use Redis replay store for multi-pod deployments.
- Enable CI audit/CodeQL and review dependency updates.
- Log/audit rejects (`E_AUTH`, `E_REPLAY`, `E_BAD_SESSION`, `E_RATE_LIMIT`) without logging payloads/keys.

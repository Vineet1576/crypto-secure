/**
 * crypto-secure v3 – NestJS guard + interceptor.
 *
 * Usage (Express platform):
 *   @UseGuards(createNestGuard({ provider }))
 *
 * The guard decrypts request envelopes and (when a client session keyset is
 * registered) wraps res.json() to encrypt responses — same as the Express
 * adapter. For non-Express platforms, pair with createNestEncryptInterceptor.
 */
import { createMiddlewareCore, type MiddlewareOptions } from "./core.js";
import { encryptV3Envelope } from "../core/envelope.js";
import { E } from "../core/errors.js";

export function createNestGuard(options: MiddlewareOptions) {
  const core = createMiddlewareCore(options);
  return class CryptoSecureGuard {
    async canActivate(ctx: any): Promise<boolean> {
      const http = ctx.switchToHttp();
      const req = http.getRequest();
      const res = http.getResponse();
      const transport = {
        method: req.method,
        path: req.path,
        body: req.body,
        headers: req.headers ?? {},
        query: req.query ?? {},
      };
      let sent: unknown;
      let status = 200;
      const headers: Record<string, string> = {};
      const writer = {
        setStatus(code: number) { status = code; return writer; },
        setHeader(name: string, value: string) { headers[name] = value; },
        sendJson(b: unknown) { sent = b; },
      };
      const result = await core.handle(transport, writer as never);
      if (result.done) {
        if (typeof res.status === "function") res.status(status);
        for (const [k, v] of Object.entries(headers)) res.setHeader?.(k, v);
        if (typeof res.json === "function") { res.json(sent ?? { ok: true }); return false; }
        res.send?.(sent ?? { ok: true });
        return false;
      }
      req.cs = result.cs;
      if (result.decrypted !== undefined) req.body = result.decrypted;
      if (result.response && typeof res.json === "function") {
        const bundle = result.response;
        const origJson = res.json.bind(res);
        res.json = (body: unknown) => {
          const p = (async () => {
            try {
              const cn = bundle.nextCn();
              const envelope = await encryptV3Envelope(body ?? {}, {
                keyset: bundle.clientKeyset,
                sid: bundle.sid,
                cn,
                ctx: bundle.ctx,
                compressionMode: options.compressionMode,
              });
              res.setHeader("x-cs-encrypted", "3");
              res.setHeader("x-cs-version", "3");
              origJson(envelope);
            } catch {
              if (!res.headersSent) res.status?.(500);
              origJson({ error: E.INTERNAL, message: "response encryption failed" });
            }
          })();
          (res as any)._csPending = p;
          return res;
        };
      }
      return true;
    }
  };
}

/**
 * Nest interceptor companion for platforms where wrapping res.json is not enough.
 * Works without RxJS type imports; handles Observable-like or Promise results.
 */
export function createNestEncryptInterceptor(_options?: MiddlewareOptions) {
  return class CryptoSecureEncryptInterceptor {
    async intercept(ctx: any, next: any): Promise<any> {
      const result = next.handle();
      // Observable (RxJS) path
      if (result && typeof result.pipe === "function") {
        // Lazy-load operators to avoid hard dependency
        try {
          // @ts-ignore -- optional peer dependency
          const rx = await import("rxjs/operators");
          return result.pipe(rx.mergeMap(async (body: unknown) => {
            const http = ctx.switchToHttp();
            const req = http.getRequest();
            const bundle = req?.csBundle;
            if (!bundle) return body;
            const cn = bundle.nextCn();
            const envelope = await encryptV3Envelope(body ?? {}, {
              keyset: bundle.clientKeyset,
              sid: bundle.sid,
              cn,
              ctx: bundle.ctx,
            });
            const res = http.getResponse();
            res?.setHeader?.("x-cs-encrypted", "3");
            return envelope;
          }));
        } catch {
          return result; // rxjs not available; fall back to guard-wrapped res.json
        }
      }
      // Promise-like fallback
      const body = await result;
      return body;
    }
  };
}

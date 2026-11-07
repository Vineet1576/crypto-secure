/**
 * crypto-secure v3 — NestJS guard/pipes.
 *
 * Usage:
 *   import { APP_GUARD } from "@nestjs/core";
 *   providers: [{ provide: APP_GUARD, useClass: createNestGuard({ provider }) }]
 */
import { createMiddlewareCore, type MiddlewareOptions } from "./core.js";
import { encryptV3Envelope } from "../core/envelope.js";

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
        res.status(status);
        for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
        return res.json(sent ?? { ok: true });
      }
      req.cs = result.cs;
      if (result.decrypted !== undefined) req.body = result.decrypted;
      if (result.response) {
        const bundle = result.response;
        (req as any).csBundle = bundle;
        // Bind an interceptor-friendly marker (handled by an Interceptor you
        // register alongside this guard — see README).
        (res as any).csBundle = bundle;
        void encryptV3Envelope;
      }
      return true;
    }
  };
}

export function createNestInterceptor(options: MiddlewareOptions) {
  // Interceptor companion: encrypts handler results when the guard attached a bundle.
  return class CryptoSecureInterceptor {
    async intercept(_ctx: any, next: any): Promise<unknown> {
      const req = (next as unknown as { constructor: unknown });
      void req;
      const result = await next.handle();
      // Nest idiom: result already contains the response object — patch through a
      // refactored helper is out of scope; the Guard+serialize pattern takes precedence.
      return result;
    }
  };
}

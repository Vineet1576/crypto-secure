/**
 * crypto-secure v3 — Koa adapter.
 *
 * Usage:
 *   app.use(createKoaMiddleware({ provider }));
 */
import type { MiddlewareOptions } from "./core.js";
import { createMiddlewareCore } from "./core.js";
import { encryptV3Envelope } from "../core/envelope.js";
import { E } from "../core/errors.js";

export function createKoaMiddleware(options: MiddlewareOptions) {
  const core = createMiddlewareCore(options);
  return async (ctx: any, next: () => Promise<void>) => {
    const transport = {
      method: ctx.method,
      path: ctx.path,
      body: ctx.request?.body,
      headers: ctx.headers ?? {},
      query: ctx.query ?? {},
    };
    const writer = {
      setStatus(code: number) {
        ctx.status = code;
        return writer;
      },
      setHeader(name: string, value: string) {
        ctx.set(name, value);
      },
      sendJson(body: unknown) {
        ctx.body = body;
      },
    };
    const result = await core.handle(transport, writer as never);
    if (result.done) return;
    ctx.cs = result.cs;
    if (result.decrypted !== undefined) ctx.request.body = result.decrypted;
    if (result.response) {
      const bundle = result.response;
      const origBody = ctx.body;
      void origBody;
      // Encrypt when route handler sets the final body (after next())
      await next();
      if (ctx.body !== undefined && ctx.body !== null) {
        const cn = bundle.nextCn();
        const envelope = await encryptV3Envelope(ctx.body, {
          keyset: bundle.clientKeyset,
          sid: bundle.sid,
          cn,
          ctx: bundle.ctx,
          compressionMode: options.compressionMode,
        });
        ctx.set("x-cs-encrypted", "3");
        ctx.body = envelope;
      }
      return;
    }
    await next();
  };
}

export { E };

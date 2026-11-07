/**
 * crypto-secure v3 — Fastify adapter (v5 / v4 compatible shape, no types imported).
 *
 * Usage:
 *   await fastify.register(createFastifyPlugin({ provider }));
 *   fastify.post("/x", async (req) => ({ echo: req.body })); // decrypted
 */
import type { MiddlewareOptions, TransportRequest, TransportResponseWriter } from "./core.js";
import { createMiddlewareCore } from "./core.js";
import { encryptV3Envelope } from "../core/envelope.js";
import { E } from "../core/errors.js";

export interface FastifyPluginOptions extends MiddlewareOptions {}

export function createFastifyPlugin(options: MiddlewareOptions) {
  const core = createMiddlewareCore(options);

  // Fastify plugin is an async function (fastify, opts) => fastify
  async function fastifySecurePlugin(fastify: any) {
    fastify.addHook("onRequest", async (req: any, reply: any) => {
      const transport: TransportRequest = {
        method: req.method,
        path: req.url.split("?")[0] ?? req.url,
        body: req.body,
        headers: req.headers ?? {},
        query: req.query ?? {},
      };
      const writer: TransportResponseWriter = {
        setStatus(code) {
          reply.status(code);
          return writer;
        },
        setHeader(name, value) {
          reply.header(name, value);
        },
        async sendJson(body) {
          await reply.send(body);
        },
      };
      const result = await core.handle(transport, writer);
      if (result.done) return reply;
      (req as any).cs = result.cs;
      if (result.decrypted !== undefined) (req as any).body = result.decrypted;
      if (result.response) {
        const bundle = result.response;
        const orig = reply.send.bind(reply);
        // Intercept send for this request only
        const origSend = reply.sent ? orig : null;
        void origSend;
        reply.callNotFound?.();
        // Fastify doesn't have res.json; we rely on the route handler returning
        // a value, which we patch via a serializer hook. Simpler: store bundle
        // on req and let the route's after-handler encrypt.
        (req as any).csBundle = bundle;
      }
      return undefined;
    });

    // Serializer hook encrypts responses that carry a bundle
    fastify.addHook("onSend", async (req: any, reply: any, payload: any) => {
      const bundle = (req as any).csBundle;
      if (!bundle) return payload;
      let body: unknown = payload;
      if (typeof payload === "string") {
        try { body = JSON.parse(payload); } catch { body = payload; }
      }
      const cn = bundle.nextCn();
      const envelope = await encryptV3Envelope(body ?? {}, {
        keyset: bundle.clientKeyset,
        sid: bundle.sid,
        cn,
        ctx: bundle.ctx,
        compressionMode: options.compressionMode,
      });
      reply.header("x-cs-encrypted", "3");
      reply.header("x-cs-version", "3");
      return JSON.stringify(envelope);
    });
  }

  (fastifySecurePlugin as any)[Symbol.for("skip-override")] = true;
  return fastifySecurePlugin;
}

export { E };

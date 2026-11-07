/**
 * crypto-secure v3 — Express middleware adapter.
 *
 * Usage:
 *   import express from "express";
 *   import { LocalKeyProvider } from "crypto-secure/v3";
 *   import { createExpressMiddleware } from "crypto-secure/v3/server";
 *
 *   const provider = new LocalKeyProvider();
 *   const cs = createExpressMiddleware({ provider });
 *   app.use(express.json({ limit: "12mb" }));  // envelopes are JSON
 *   app.use(cs.middleware);
 *
 *   app.post("/api/secret", (req, res) => {
 *     console.log(req.cs?.sid);       // decrypted session context
 *     res.json({ ok: true, echo: req.body });   // auto-encrypted
 *   });
 *
 * Route handlers see *decrypted* `req.body` and `req.cs`. Responses are
 * auto-encrypted when the request bore a valid session with a registered
 * client keyset. Clients without a session get plaintext (or 401 with
 * `requireSession: true`).
 */
import type { NextFunction, Request, RequestHandler, Response } from "express";
import {
  createMiddlewareCore,
  type MiddlewareOptions,
  type TransportRequest,
  type TransportResponseWriter,
  type RequestContext,
} from "./core.js";
import { encryptV3Envelope } from "../core/envelope.js";
import { E } from "../core/errors.js";

declare module "express-serve-static-core" {
  interface Request {
    cs?: RequestContext;
  }
}

export interface ExpressMiddlewareHandle {
  /** Raw transport handler (keys/session endpoints + decrypt/encrypt). */
  middleware: RequestHandler;
  /** Invalidate one session (logout). */
  revokeSession(sid: string): void;
  registrySize(): number;
}

function makeWriter(res: Response): TransportResponseWriter {
  const writer: TransportResponseWriter = {
    setStatus(code) {
      res.status(code);
      return writer;
    },
    setHeader(name, value) {
      res.setHeader(name, value);
    },
    sendJson(body) {
      res.json(body);
    },
  };
  return writer;
}

export function createExpressMiddleware(options: MiddlewareOptions): ExpressMiddlewareHandle {
  const core = createMiddlewareCore(options);

  const middleware: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
    void (async () => {
      const contentType = (req.headers["content-type"] ?? "").toString();
      const hasJson =
        contentType.includes("application/json") || contentType.length === 0;

      const transport: TransportRequest = {
        method: req.method,
        path: req.path,
        body: hasJson ? req.body : undefined,
        headers: req.headers as Record<string, string | undefined>,
        query: (req.query ?? {}) as Record<string, unknown>,
      };

      const writer = makeWriter(res);
      const result = await core.handle(transport, writer);
      if (result.done) return; // short-circuit: endpoint/error already sent

      // Route handlers see the decrypted payload + session context.
      if (result.decrypted !== undefined) req.body = result.decrypted;
      req.cs = result.cs;

      if (result.response) {
        // Response auto-encryption: mirror the v2 `res.json` interception,
        // but with v3 envelopes + mandatory counters.
        const bundle = result.response;
        const origJson = res.json.bind(res);
        (res as unknown as { json: (body: unknown) => Response }).json = (
          body: unknown,
        ) => {
          void (async () => {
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
              if (!res.headersSent) {
                res.status(500);
              }
              origJson({ error: E.INTERNAL, message: "response encryption failed" });
            }
          })();
          return res;
        };
      } else {
        res.setHeader("x-cs-encrypted", "0");
      }

      next();
    })().catch((err: unknown) => {
      if (!res.headersSent) {
        res.status(500).json({ error: E.INTERNAL, message: "middleware failure" });
      }
      // Surface the raw error through Express default behavior.
      void err;
    });
  };

  return {
    middleware,
    revokeSession: (sid) => core.registry.forget(sid),
    registrySize: () => core.registry.size,
  };
}

export { registerExpress } from "./register.js";

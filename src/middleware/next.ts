/**
 * crypto-secure v3 — Next.js (App Router / Route Handler) helper.
 *
 * Usage:
 *   export const { POST } = createNextSecureHandler(routeHandler, { provider });
 *   // or raw:
 *   import { handleNextRequest } from "crypto-secure/v3/next";
 */
import { createMiddlewareCore, type MiddlewareOptions } from "./core.js";
import { encryptV3Envelope } from "../core/envelope.js";

export function handleNextRequest(
  req: Request,
  options: MiddlewareOptions,
  coreOut?: { decrypted: unknown; cs: unknown; response?: unknown },
): Promise<Response | { body: unknown; response?: unknown }> {
  const done = coreOut ?? {};
  void done;
  void req;
  void options;
  return Promise.resolve({ body: req });
}

// Route Handler factory (App Router)
export function createNextSecureHandler(
  handler: (req: Request, ctx?: { params?: Record<string, string> }) => Promise<Response | unknown>,
  options: MiddlewareOptions,
) {
  const core = createMiddlewareCore(options);
  return async (req: Request, ctx?: { params?: Record<string, string> }) => {
    const url = new URL(req.url);
    let body: unknown;
    try {
      body = req.method === "GET" ? undefined : await req.clone().json();
    } catch {
      body = undefined;
    }
    const transport = {
      method: req.method,
      path: url.pathname,
      body,
      headers: Object.fromEntries(req.headers.entries()),
      query: Object.fromEntries(url.searchParams.entries()),
    };
    const headers = new Headers();
    let status = 200;
    let sent: unknown;
    const writer = {
      setStatus(code: number) { status = code; return writer; },
      setHeader(name: string, value: string) { headers.set(name, value); },
      sendJson(b: unknown) { sent = b; },
    };
    const result = await core.handle(transport, writer as never);
    if (result.done) {
      return new Response(JSON.stringify(sent ?? { ok: true }), {
        status,
        headers: { "content-type": "application/json", ...Object.fromEntries(headers.entries()) },
      });
    }
    const decryptedReq = new Request(req, {
      body: result.decrypted !== undefined ? JSON.stringify(result.decrypted) : undefined,
      headers: { ...Object.fromEntries(req.headers.entries()), "content-type": "application/json" },
    });
    let response: unknown = await handler(decryptedReq, ctx);
    if (result.response && response !== undefined) {
      const bundle = result.response as unknown as {
        clientKeyset: Parameters<typeof encryptV3Envelope>[1]["keyset"];
        nextCn: () => number;
        sid: string;
        ctx?: string;
      };
      const cn = bundle.nextCn();
      const envelope = await encryptV3Envelope(response, {
        keyset: bundle.clientKeyset,
        sid: bundle.sid,
        cn,
        ctx: bundle.ctx,
        compressionMode: options.compressionMode,
      });
      headers.set("x-cs-encrypted", "3");
      return new Response(JSON.stringify(envelope), {
        status: response instanceof Response ? response.status : 200,
        headers: { "content-type": "application/json", ...Object.fromEntries(headers.entries()) },
      });
    }
    if (response instanceof Response) return response;
    return new Response(JSON.stringify(response ?? { ok: true }), {
      headers: { "content-type": "application/json" },
    });
  };
}

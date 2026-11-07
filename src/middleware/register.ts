/**
 * Convenience helper: register the middleware on an Express app.
 */
import type { Express } from "express";
import { createExpressMiddleware, type ExpressMiddlewareHandle } from "./express.js";
import type { MiddlewareOptions } from "./core.js";

export function registerExpress(
  app: Express,
  options: MiddlewareOptions,
): ExpressMiddlewareHandle {
  const handle = createExpressMiddleware(options);
  app.use(handle.middleware);
  return handle;
}

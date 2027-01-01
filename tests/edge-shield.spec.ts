import { describe, it, expect } from "vitest";
import express from "express";
import supertest from "supertest";
import { createEdgeShield } from "../src/index.js";

describe("Phase 6: Edge Shield", () => {
  it("blocks .env/.git probes and allows normal paths", async () => {
    const events: any[] = [];
    const app = express();
    app.use(createEdgeShield({ onAudit: (e) => events.push(e) }));
    app.get("/ok", (_req, res) => res.json({ ok: true }));
    const ok = await supertest(app).get("/ok");
    expect(ok.status).toBe(200);
    const env = await supertest(app).get("/.env");
    expect(env.status).toBe(404);
    const git = await supertest(app).get("/.git/config");
    expect(git.status).toBe(404);
    expect(events.some(e => e.kind === "blocked_path")).toBe(true);
  });
});

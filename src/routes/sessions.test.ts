import Fastify from "fastify";
import type { Redis } from "ioredis";
import type { Pool } from "mysql2/promise";
import { expect, it, vi } from "vitest";

import { generateTestSigningKey } from "../test-support/signing-key.js";
import { listSessions, signAccessToken } from "../tokens.js";
import { sessionsRoutes } from "./sessions.js";

const created = "2026-12-01T12:30:00.000Z";
const updated = "2026-12-04T12:30:00.000Z";

it("serializes Redis expiry in UTC and keeps the current family and activity order in one read", async () => {
  const expires = "2026-12-18T12:30:00.123Z";
  const evaluate = vi.fn().mockResolvedValue([
    ["other", created, created, -1],
    ["current", created, updated, Date.parse(expires), "내 기기 📱"],
  ]);
  const redis = { eval: evaluate } as unknown as Redis;
  const pool = { query: async () => [[{ credential_version: 3 }]] } as unknown as Pool;
  const signingKey = await generateTestSigningKey();
  const tokenEnv = { issuer: "auth.test", accessTtlSeconds: 3600, refreshTtlSeconds: 60 };
  const { token } = await signAccessToken("alice", signingKey, tokenEnv, 3, "current");
  const app = Fastify();
  app.register(sessionsRoutes, { redis, pool, signingKey, tokenEnv });
  try {
    const response = await app.inject({ method: "GET", url: "/sessions", headers: { authorization: `Bearer ${token}` } });
    expect(response.statusCode).toBe(200);
    expect(response.json().sessions).toEqual([
      { family_id: "current", created_at: created, last_active_at: updated, is_current: true, refresh_expires_at: expires, label: "내 기기 📱" },
      { family_id: "other", created_at: created, last_active_at: created, is_current: false },
    ]);
    expect(evaluate).toHaveBeenCalledExactlyOnceWith(expect.any(String), 1, "auth:userfam:alice", "alice", 3);
  } finally {
    await app.close();
  }
});

async function labelFixture() {
  const evaluate = vi.fn().mockResolvedValue(1);
  const redis = { eval: evaluate } as unknown as Redis;
  const pool = { query: async () => [[{ credential_version: 3 }]] } as unknown as Pool;
  const signingKey = await generateTestSigningKey();
  const tokenEnv = { issuer: "auth.test", accessTtlSeconds: 3600, refreshTtlSeconds: 60 };
  const { token } = await signAccessToken("alice", signingKey, tokenEnv, 3, "current");
  const stale = await signAccessToken("alice", signingKey, tokenEnv, 2, "current");
  const app = Fastify();
  app.register(sessionsRoutes, { redis, pool, signingKey, tokenEnv });
  const patch = (body: unknown, bearer = token) => app.inject({
    method: "PATCH", url: "/sessions/other",
    headers: { authorization: bearer ? `Bearer ${bearer}` : "", "content-type": "application/json" },
    payload: JSON.stringify(body),
  });
  return { app, evaluate, patch, stale };
}

it("trims a 40-code-point label, scopes it to the caller and returns explicit null on clear", async () => {
  const { app, evaluate, patch } = await labelFixture();
  try {
    const label = "한📱".repeat(20);
    const response = await patch({ label: `  ${label}  ` });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ family_id: "other", label });
    expect(evaluate).toHaveBeenCalledExactlyOnceWith(expect.any(String), 3, "auth:rtfam:other",
      "auth:session:other", "auth:userfam:alice", "alice", "other", 3, label);
    expect((await patch({ label: null })).json()).toEqual({ family_id: "other", label: null });
    expect(evaluate.mock.lastCall?.at(-1)).toBe("");
    evaluate.mockResolvedValueOnce(0);
    const missing = await patch({ label: "홈" });
    expect(missing.statusCode).toBe(404);
    expect(missing.json()).toEqual({ error: "not_found" });
  } finally {
    await app.close();
  }
});

it("rejects unsafe or coerced labels, extra fields and stale credentials before the Redis write", async () => {
  const { app, evaluate, patch, stale } = await labelFixture();
  try {
    for (const label of ["", "   ", "📱".repeat(41), "a\n", "\tb", "a\u0085b", "a\u2028b", "a\u2029b",
      "\u061cX", "a\u200fb", "a\u202eb", "a\u2069b", "\ud800", 1, false, ["name"], {}]) {
      expect((await patch({ label })).statusCode).toBe(400);
    }
    for (const body of [null, {}, [], { label: "pc", user_id: "other" }]) {
      expect((await patch(body)).statusCode).toBe(400);
    }
    expect((await patch({ label: "pc" }, "")).statusCode).toBe(401);
    expect((await patch({ label: "pc" }, stale.token)).statusCode).toBe(401);
    expect(evaluate).not.toHaveBeenCalled();
  } finally {
    await app.close();
  }
});

it("omits an unrepresentable expiry without dropping a legacy session or guessing its identity", async () => {
  const redis = { eval: async () => [["legacy", created, updated, Number.MAX_SAFE_INTEGER]] } as unknown as Redis;
  expect(await listSessions(redis, "alice")).toEqual([
    { family_id: "legacy", created_at: created, last_active_at: updated, is_current: false },
  ]);
});

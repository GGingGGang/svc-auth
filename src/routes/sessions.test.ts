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
    ["current", created, updated, Date.parse(expires)],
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
      { family_id: "current", created_at: created, last_active_at: updated, is_current: true, refresh_expires_at: expires },
      { family_id: "other", created_at: created, last_active_at: created, is_current: false },
    ]);
    expect(evaluate).toHaveBeenCalledExactlyOnceWith(expect.any(String), 1, "auth:userfam:alice", "alice", 3);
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

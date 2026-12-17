import Fastify from "fastify";
import type { Pool } from "mysql2/promise";
import { expect, it, vi } from "vitest";

import { registerCors } from "../cors.js";
import { generateTestSigningKey } from "../test-support/signing-key.js";
import { signAccessToken } from "../tokens.js";
import { accountRoutes } from "./account.js";

const url = "/account/planning";
const defaults = { start_time: "09:00", end_time: "18:00", duration_minutes: 60 };
const timezone = "Asia/Seoul";
const weekdays = [1, 2, 3, 4, 5, 6, 7];

async function fixture() {
  const signingKey = await generateTestSigningKey();
  const tokenEnv = { issuer: "auth.test", accessTtlSeconds: 3600, refreshTtlSeconds: 60 };
  const { token } = await signAccessToken("alice", signingKey, tokenEnv, 3);
  const headers = { authorization: `Bearer ${token}` };
  const conn = {
    beginTransaction: vi.fn(), commit: vi.fn(), rollback: vi.fn(), release: vi.fn(),
    execute: vi.fn().mockResolvedValue([[{ timezone }]]),
  };
  const pool = {
    execute: vi.fn().mockResolvedValue([[{ planning: null, timezone }]]),
    getConnection: vi.fn().mockResolvedValue(conn),
  };
  const app = Fastify();
  registerCors(app, "https://web.test");
  app.register(accountRoutes, { pool: pool as unknown as Pool, signingKey, tokenEnv });
  const get = () => app.inject({ method: "GET", url, headers });
  const put = (body: unknown) => app.inject({
    method: "PUT", url, headers: { ...headers, "content-type": "application/json" }, payload: JSON.stringify(body),
  });
  return { app, pool, conn, get, put };
}

it("reads defaults and the current timezone, writes only planning and resets to SQL NULL", async ({ onTestFinished }) => {
  const { app, pool, conn, get, put } = await fixture();
  onTestFinished(() => app.close());
  expect((await get()).json()).toEqual({ ...defaults, weekdays, buffer_minutes: 0, timezone });
  expect(pool.execute).toHaveBeenCalledWith(expect.stringContaining("credential_version = ?"), ["alice", 3]);
  const plan = { start_time: "00:00", end_time: "12:00", duration_minutes: 720 };
  expect((await put(plan)).json()).toEqual({ ...plan, weekdays, buffer_minutes: 0, timezone });
  expect(conn.execute).toHaveBeenNthCalledWith(1, expect.stringContaining("FOR UPDATE"), ["alice", 3]);
  expect(conn.execute).toHaveBeenNthCalledWith(2, expect.stringContaining("SET planning = ?"), [JSON.stringify(plan), "alice"]);
  pool.execute.mockResolvedValueOnce([[{ planning: plan, timezone: "UTC" }]]);
  expect((await get()).json()).toEqual({ ...plan, weekdays, buffer_minutes: 0, timezone: "UTC" });
  expect((await put({ start_time: "23:58", end_time: "23:59", duration_minutes: 1 })).statusCode).toBe(200);
  expect((await put({ reset: true })).json()).toEqual({ ...defaults, weekdays, buffer_minutes: 0, timezone });
  expect(conn.execute).toHaveBeenLastCalledWith(expect.any(String), [null, "alice"]);
  expect(conn.commit).toHaveBeenCalledTimes(3);
  expect(conn.release).toHaveBeenCalledTimes(3);
});

it("sorts ISO weekdays and preserves the latest locked selection when an older client writes", async ({ onTestFinished }) => {
  const { app, pool, conn, get, put } = await fixture();
  onTestFinished(() => app.close());
  const plan = { ...defaults, weekdays: [1, 3, 5] };
  expect((await put({ ...defaults, weekdays: [5, 1, 3] })).json()).toEqual({ ...plan, buffer_minutes: 0, timezone });
  expect(conn.execute).toHaveBeenLastCalledWith(expect.any(String), [JSON.stringify(plan), "alice"]);
  pool.execute.mockResolvedValueOnce([[{ planning: { ...defaults, weekdays: [3, 1, 5] }, timezone }]]);
  expect((await get()).json()).toEqual({ ...plan, buffer_minutes: 0, timezone });
  const latest = { ...defaults, weekdays: [6, 7] };
  conn.execute.mockResolvedValueOnce([[{ planning: latest, timezone }]]);
  const edit = { ...defaults, duration_minutes: 15 };
  expect((await put(edit)).json()).toEqual({ ...edit, weekdays: [6, 7], buffer_minutes: 0, timezone });
  expect(conn.execute).toHaveBeenNthCalledWith(3, expect.stringMatching(/SELECT timezone, planning .*FOR UPDATE/s), ["alice", 3]);
  expect(conn.execute).toHaveBeenLastCalledWith(expect.any(String), [JSON.stringify({ ...edit, weekdays: [6, 7] }), "alice"]);
  for (const days of [[1], [1, 2, 3, 4, 5], weekdays]) {
    expect((await put({ ...defaults, weekdays: days })).json()).toEqual({ ...defaults, weekdays: days, buffer_minutes: 0, timezone });
  }
  conn.execute.mockResolvedValueOnce([[{ planning: latest, timezone }]]);
  expect((await put({ reset: true })).json()).toEqual({ ...defaults, weekdays, buffer_minutes: 0, timezone });
  expect(conn.execute).toHaveBeenLastCalledWith(expect.any(String), [null, "alice"]);
});

it("merges days and buffer independently and removes a zero buffer from stored JSON", async ({ onTestFinished }) => {
  const { app, pool, conn, get, put } = await fixture();
  onTestFinished(() => app.close());
  const weekend = { ...defaults, weekdays: [6, 7] };
  const saved = { ...weekend, buffer_minutes: 120 };
  pool.execute.mockResolvedValueOnce([[{ planning: saved, timezone }]]);
  expect((await get()).json()).toEqual({ ...saved, timezone });
  for (const [payload, expected] of [
    [defaults, saved],
    [{ ...defaults, weekdays: [1] }, { ...saved, weekdays: [1] }],
    [{ ...defaults, buffer_minutes: 1 }, { ...weekend, buffer_minutes: 1 }],
    [{ ...defaults, buffer_minutes: 0 }, { ...weekend, buffer_minutes: 0 }],
  ] as const) {
    conn.execute.mockResolvedValueOnce([[{ planning: saved, timezone }]]);
    expect((await put(payload)).json()).toEqual({ ...expected, timezone });
    expect(JSON.parse(conn.execute.mock.lastCall![1][0])).toEqual(expected.buffer_minutes ? expected : weekend);
  }
  conn.execute.mockResolvedValueOnce([[{ planning: weekend, timezone }]]);
  expect((await put({ ...defaults, buffer_minutes: 120 })).json()).toEqual({ ...saved, timezone });
  conn.execute.mockResolvedValueOnce([[{ planning: saved, timezone }]]);
  expect((await put({ reset: true })).json()).toEqual({ ...defaults, weekdays, buffer_minutes: 0, timezone });
  expect(conn.execute).toHaveBeenLastCalledWith(expect.any(String), [null, "alice"]);
});

it("rejects partial, extra, coerced, overnight and overlong requests before writing", async ({ onTestFinished }) => {
  const { app, pool, put } = await fixture();
  onTestFinished(() => app.close());
  for (const input of [
    null, [], {}, { reset: false }, { reset: "true" }, { reset: 1 }, { reset: true, ...defaults },
    { reset: true, weekdays }, { weekdays }, { ...defaults, weekdays, extra: true },
    { reset: true, buffer_minutes: 0 }, { ...defaults, buffer_minutes: 1, extra: "x" }, { buffer_minutes: 10 },
    ...[-1, 121, 0.5, null, false, true, "0", "10", [10], {}].map(buffer_minutes => ({ ...defaults, buffer_minutes })),
    ...[1, "1", null, {}, [], [1, 1], [0], [8], [1.5], ["1"], [true], [null], [[1]], [...weekdays, 1]]
      .map(weekdays => ({ ...defaults, weekdays })),
    { start_time: "09:00", end_time: "18:00" }, { ...defaults, timezone }, { ...defaults, userId: "bob" },
    ...["9:00", "24:00", "00:60", "00:00:00", " 09:00", "18:00", "23:59", ["09:00"]].map(start_time => ({ ...defaults, start_time })),
    ...[true, null, "60", [60], 0, 1.5, 541, 721].map(duration_minutes => ({ ...defaults, duration_minutes })),
    { start_time: "00:00", end_time: "23:59", duration_minutes: 721 },
  ]) {
    expect((await put(input)).statusCode).toBe(400);
  }
  expect(pool.getConnection).not.toHaveBeenCalled();
});

it("allows PUT preflight but rejects missing or stale credentials and releases failed writes", async ({ onTestFinished }) => {
  const { app, pool, conn, get, put } = await fixture();
  onTestFinished(() => app.close());
  const preflight = await app.inject({
    method: "OPTIONS", url, headers: { origin: "https://web.test", "access-control-request-method": "PUT" },
  });
  expect(preflight.statusCode).toBe(204);
  expect(preflight.headers["access-control-allow-methods"]).toContain("PUT");
  expect((await app.inject({ method: "GET", url })).statusCode).toBe(401);
  expect((await app.inject({ method: "PUT", url, payload: defaults })).statusCode).toBe(401);
  expect(pool.getConnection).not.toHaveBeenCalled();
  pool.execute.mockResolvedValueOnce([[]]);
  conn.execute.mockResolvedValueOnce([[]]);
  expect((await get()).statusCode).toBe(401);
  expect((await put(defaults)).statusCode).toBe(401);
  expect(conn.execute).toHaveBeenCalledOnce();
  conn.execute.mockResolvedValueOnce([[{ timezone }]]).mockRejectedValueOnce(new Error("write failed"));
  expect((await put(defaults)).statusCode).toBe(500);
  expect(conn.commit).not.toHaveBeenCalled();
  expect(conn.rollback).toHaveBeenCalledTimes(2);
  expect(conn.release).toHaveBeenCalledTimes(2);
});

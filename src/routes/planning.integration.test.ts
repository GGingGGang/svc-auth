import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

import { MySqlContainer } from "@testcontainers/mysql";
import Fastify from "fastify";
import { createPool, type RowDataPacket } from "mysql2/promise";
import { expect, it } from "vitest";

import { generateTestSigningKey } from "../test-support/signing-key.js";
import { signAccessToken } from "../tokens.js";
import { accountRoutes } from "./account.js";

it("upgrades existing accounts and isolates planning across devices, concurrent writes and account changes", async () => {
  const mysql = await new MySqlContainer("mysql:8").withDatabase("auth").start();
  const pool = createPool({
    host: mysql.getHost(), port: mysql.getMappedPort(3306),
    user: mysql.getUsername(), password: mysql.getUserPassword(), database: mysql.getDatabase(),
    multipleStatements: true,
  });
  const app = Fastify();
  try {
    const migrate = async (name: string) => {
      const sql = await readFile(new URL(`../../db/migrations/${name}.up.sql`, import.meta.url), "utf8");
      await pool.query(sql);
    };
    for (const name of ["0001_init", "0002_login_lockout", "0003_credential_version", "0004_account_lifecycle", "0005_operator_account_audit"]) {
      await migrate(name);
    }
    const createUser = async (id: string, emailId = id) => pool.execute(
      "INSERT INTO users (id,email,display_name,timezone,email_verified_at) VALUES (UUID_TO_BIN(?), ?, 'Name', 'Asia/Seoul', NOW())",
      [id, `${emailId}@example.test`],
    );
    const alice = randomUUID();
    const bob = randomUUID();
    await createUser(alice);
    await migrate("0006_account_planning");
    await createUser(bob);

    const signingKey = await generateTestSigningKey();
    const tokenEnv = { issuer: "auth.integration", accessTtlSeconds: 3600, refreshTtlSeconds: 3600 };
    app.register(accountRoutes, { pool, signingKey, tokenEnv });
    const login = async (id: string) => ({
      authorization: `Bearer ${(await signAccessToken(id, signingKey, tokenEnv, 0, randomUUID())).token}`,
    });
    const first = await login(alice);
    const second = await login(alice);
    const other = await login(bob);
    const url = "/account/planning";
    const get = (headers = second) => app.inject({ method: "GET", url, headers });
    const put = (payload: object, headers = first) => app.inject({ method: "PUT", url, headers, payload });
    const weekdays = [1, 2, 3, 4, 5, 6, 7];
    const version = expect.stringMatching(/^[0-9a-f]{64}$/);
    const defaults = { start_time: "09:00", end_time: "18:00", duration_minutes: 60, weekdays, buffer_minutes: 0, timezone: "Asia/Seoul", version };
    const morning = { start_time: "07:00", end_time: "10:00", duration_minutes: 30 };
    const evening = { start_time: "19:30", end_time: "21:00", duration_minutes: 45 };
    expect((await get()).json()).toEqual(defaults);
    await pool.execute("UPDATE users SET planning = ? WHERE id = UUID_TO_BIN(?)", [JSON.stringify(morning), alice]);
    expect((await get()).json()).toEqual({ ...defaults, ...morning });
    expect((await put({ ...morning, weekdays: [7, 6] })).json()).toEqual({ ...defaults, ...morning, weekdays: [6, 7] });
    const beforeZoneChange = (await put({ ...evening, buffer_minutes: 120 }, second)).json();
    expect(beforeZoneChange).toEqual({
      ...evening, weekdays: [6, 7], buffer_minutes: 120, timezone: "Asia/Seoul", version,
    });
    expect((await get(other)).json()).toEqual(defaults);
    const profile = await app.inject({ method: "PATCH", url: "/account", headers: second, payload: { timezone: "UTC" } });
    expect(profile.statusCode).toBe(200);
    expect((await put({ ...morning, if_version: beforeZoneChange.version })).statusCode).toBe(412);
    expect((await get()).json()).toEqual({ ...evening, weekdays: [6, 7], buffer_minutes: 120, timezone: "UTC", version });
    expect((await put({ ...evening, buffer_minutes: 0 })).statusCode).toBe(200);
    const [cleared] = await pool.execute<RowDataPacket[]>("SELECT planning FROM users WHERE id = UUID_TO_BIN(?)", [alice]);
    expect(cleared[0].planning).toEqual({ ...evening, weekdays: [6, 7] });
    expect((await put({ reset: true })).json()).toEqual({ ...defaults, timezone: "UTC" });
    expect((await get()).json()).toEqual({ ...defaults, timezone: "UTC" });
    const selected = [1, 3, 5];
    const writes = await Promise.all([put({ ...morning, weekdays: selected }), put({ ...evening, buffer_minutes: 15 }, second)]);
    expect(writes[0].json()).toMatchObject({ ...morning, weekdays: selected, timezone: "UTC" });
    expect([0, 15]).toContain(writes[0].json().buffer_minutes);
    expect(writes[1].json()).toMatchObject({ ...evening, buffer_minutes: 15, timezone: "UTC" });
    expect([weekdays, selected]).toContainEqual(writes[1].json().weekdays);
    const saved = (await get()).json();
    expect(saved.weekdays).toEqual(selected);
    expect(saved.buffer_minutes).toBe(15);
    expect(writes.map(result => result.json())).toContainEqual(saved);

    const attempts = await Promise.all([
      put({ ...morning, duration_minutes: 20, if_version: saved.version }),
      put({ ...evening, duration_minutes: 35, if_version: saved.version }, second),
    ]);
    expect(attempts.map(r => r.statusCode).sort()).toEqual([200, 412]);
    expect(attempts.find(r => r.statusCode === 412)!.json()).toEqual({ error: "planning_changed" });
    const winner = attempts.find(r => r.statusCode === 200)!.json();
    expect(winner).toMatchObject({ weekdays: selected, buffer_minutes: 15, version });
    expect(winner.version).not.toBe(saved.version);
    expect((await put({ reset: true, if_version: saved.version })).statusCode).toBe(412);
    expect((await get()).json()).toEqual(winner);

    const lock = await pool.getConnection();
    try {
      await lock.beginTransaction();
      await lock.execute("UPDATE users SET credential_version = 1 WHERE id = UUID_TO_BIN(?)", [alice]);
      const competing = put({ reset: true }).then(result => result.statusCode);
      await lock.commit();
      expect(await competing).toBe(401);
    } finally {
      lock.release();
    }
    expect((await get()).statusCode).toBe(401);
    const [rows] = await pool.execute<RowDataPacket[]>("SELECT planning, timezone FROM users WHERE id = UUID_TO_BIN(?)", [alice]);
    const { version: currentVersion, ...persisted } = winner;
    expect({ ...rows[0].planning, timezone: rows[0].timezone }).toEqual(persisted);
    expect((await put({ reset: true, if_version: currentVersion })).statusCode).toBe(401);
    await pool.execute("UPDATE users SET status = 'deleting' WHERE id = UUID_TO_BIN(?)", [bob]);
    expect((await put(morning, other)).statusCode).toBe(401);
    expect((await get(other)).statusCode).toBe(401);
    await pool.execute("DELETE FROM users WHERE id = UUID_TO_BIN(?)", [alice]);
    const replacement = randomUUID();
    await createUser(replacement, alice);
    expect((await get()).statusCode).toBe(401);
    expect((await get(await login(replacement))).json()).toEqual(defaults);
  } finally {
    await app.close();
    await pool.end();
    await mysql.stop();
  }
}, 180_000);

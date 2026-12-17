import { MySqlContainer } from "@testcontainers/mysql";
import type { RowDataPacket } from "mysql2/promise";
import { expect, it } from "vitest";

import { createDbPool, createMigrationConnection } from "./db.js";
import { mysqlTestConfig } from "./test-support/mysql.js";

it("keeps migrations, pooled operations and new connections in UTC on a +09:00 MySQL server", async () => {
  const mysql = await new MySqlContainer("mysql:8")
    .withDatabase("auth")
    .withCommand(["--default-time-zone=+09:00"])
    .start();
  const config = await mysqlTestConfig(mysql, 2);
  const pool = createDbPool(config);
  const probe = "SELECT @@session.time_zone AS session_zone, @@global.time_zone AS server_zone";
  const expected = { session_zone: "+00:00", server_zone: "+09:00" };
  try {
    const migration = await createMigrationConnection(config);
    try {
      expect((await migration.query<RowDataPacket[]>(probe))[0][0]).toEqual(expected);
      const [tls] = await migration.query<RowDataPacket[]>("SHOW SESSION STATUS LIKE 'Ssl_cipher'");
      expect(tls[0].Value).toBeTruthy();
      await migration.query(`
        CREATE TABLE pending_mail (next_attempt_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3));
        INSERT INTO pending_mail () VALUES ();
      `);
    } finally {
      await migration.end();
    }
    expect((await pool.query<RowDataPacket[]>(probe))[0][0]).toEqual(expected);
    const [tls] = await pool.query<RowDataPacket[]>("SHOW SESSION STATUS LIKE 'Ssl_cipher'");
    expect(tls[0].Value).toBeTruthy();
    const first = await pool.getConnection();
    try {
      expect((await first.query<RowDataPacket[]>(probe))[0][0]).toEqual(expected);
      // Holding the first connection forces execute() onto a second session.
      expect((await pool.execute<RowDataPacket[]>(probe))[0][0]).toEqual(expected);
      const [rows] = await pool.execute<RowDataPacket[]>(
        "SELECT next_attempt_at FROM pending_mail WHERE next_attempt_at <= UTC_TIMESTAMP(3)",
      );
      expect(rows).toHaveLength(1);
      expect(Math.abs(rows[0].next_attempt_at.getTime() - Date.now())).toBeLessThan(60_000);
    } finally {
      first.destroy();
    }
    const held = await pool.getConnection();
    try {
      expect((await pool.query<RowDataPacket[]>(probe))[0][0]).toEqual(expected);
    } finally {
      held.release();
    }
  } finally {
    await pool.end();
    await mysql.stop();
  }
}, 180_000);

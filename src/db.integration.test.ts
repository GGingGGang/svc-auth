import { MySqlContainer } from "@testcontainers/mysql";
import type { RowDataPacket } from "mysql2/promise";
import { expect, it } from "vitest";

import { createDbPool, createMigrationConnection, loadDbConfig } from "./db.js";

it("keeps migrations, pooled operations and new connections in UTC on a +09:00 MySQL server", async () => {
  const mysql = await new MySqlContainer("mysql:8")
    .withDatabase("auth")
    .withCommand(["--default-time-zone=+09:00"])
    .start();
  const config = loadDbConfig({
    DB_HOST: mysql.getHost(), DB_PORT: String(mysql.getPort()), DB_NAME: mysql.getDatabase(),
    DB_USER: mysql.getUsername(), DB_PASSWORD: mysql.getUserPassword(), DB_SSL: "false", DB_POOL_SIZE: "2",
  });
  const pool = createDbPool(config);
  const probe = "SELECT @@session.time_zone AS session_zone, @@global.time_zone AS server_zone";
  const expected = { session_zone: "+00:00", server_zone: "+09:00" };
  try {
    const migration = await createMigrationConnection(config);
    try {
      expect((await migration.query<RowDataPacket[]>(probe))[0][0]).toEqual(expected);
      await migration.query(`
        CREATE TABLE pending_mail (next_attempt_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3));
        INSERT INTO pending_mail () VALUES ();
      `);
    } finally {
      await migration.end();
    }
    expect((await pool.query<RowDataPacket[]>(probe))[0][0]).toEqual(expected);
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

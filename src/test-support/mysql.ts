import type { StartedMySqlContainer } from "@testcontainers/mysql";
import type { Pool } from "mysql2/promise";

import { createDbPool, createMigrationConnection, type DbConfig } from "../db.js";

// Use the CA generated for this isolated MySQL instance. A fresh MySQL 8
// account requires a protected first login before the server can cache it.
export async function mysqlTestConfig(mysql: StartedMySqlContainer, connectionLimit = 5): Promise<DbConfig> {
  const ca = await mysql.exec(["cat", "/var/lib/mysql/ca.pem"]);
  if (ca.exitCode !== 0 || !ca.stdout.includes("-----BEGIN CERTIFICATE-----")) {
    throw new Error("MySQL test container did not supply its public CA certificate");
  }
  return {
    host: mysql.getHost(), port: mysql.getPort(), database: mysql.getDatabase(),
    user: mysql.getUsername(), password: mysql.getUserPassword(), connectionLimit,
    ssl: true, sslRejectUnauthorized: true, sslCa: ca.stdout,
  };
}

export async function applyTestSql(config: DbConfig, sql: string): Promise<void> {
  const connection = await createMigrationConnection(config);
  try {
    await connection.query(sql);
  } finally {
    await connection.end();
  }
}

export async function migratedTestPool(mysql: StartedMySqlContainer, sql: string, connectionLimit = 5): Promise<Pool> {
  const config = await mysqlTestConfig(mysql, connectionLimit);
  await applyTestSql(config, sql);
  return createDbPool(config);
}

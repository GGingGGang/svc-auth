import { createPool, type PoolOptions, type PoolConnection } from "mysql2";
import { createConnection, type Connection, type Pool } from "mysql2/promise";

export interface DbConfig {
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
  ssl: boolean;
  sslRejectUnauthorized: boolean;
  sslCa?: string;
  connectionLimit: number;
}

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  return value.toLowerCase() !== "false";
}

// DB_PORT/DB_SSL/DB_SSL_REJECT_UNAUTHORIZED let the same pool code target a non-default
// port/host (local MySQL, testcontainers) without touching the HeatWave defaults below.
// sslRejectUnauthorized defaults to false because HeatWave's server cert has no IP SAN —
// full verification fails; encryption in transit still holds without it.
export function loadDbConfig(env: NodeJS.ProcessEnv = process.env): DbConfig {
  return {
    host: env.DB_HOST ?? "127.0.0.1",
    port: Number(env.DB_PORT ?? 3306),
    user: env.DB_USER ?? "root",
    password: env.DB_PASSWORD ?? "",
    database: env.DB_NAME ?? "auth",
    ssl: parseBool(env.DB_SSL, true),
    sslRejectUnauthorized: parseBool(env.DB_SSL_REJECT_UNAUTHORIZED, false),
    connectionLimit: Number(env.DB_POOL_SIZE ?? 10),
  };
}

function dbOptions(config: DbConfig): PoolOptions {
  return {
    host: config.host,
    port: config.port,
    user: config.user,
    password: config.password,
    database: config.database,
    timezone: "Z",
    ssl: config.ssl ? {
      rejectUnauthorized: config.sslRejectUnauthorized,
      ...(config.sslCa ? { ca: config.sslCa } : {}),
    } : undefined,
    waitForConnections: true,
    connectionLimit: config.connectionLimit,
  };
}

// Client timezone only controls JS Date conversion. MySQL also needs a UTC
// session for TIMESTAMP defaults and comparisons against UTC_TIMESTAMP().
const setUtc = "SET SESSION time_zone = '+00:00'";

export function createDbPool(config: DbConfig = loadDbConfig()): Pool {
  const pool = createPool(dbOptions(config));
  // mysql2's query, execute and explicit getConnection all acquire through
  // this callback pool. The 'connection' event cannot await initialization.
  const acquire = pool.getConnection.bind(pool);
  const initialized = new WeakSet<PoolConnection>();
  pool.getConnection = (done) => {
    acquire((error, connection) => {
      if (error || initialized.has(connection)) return done(error, connection);
      connection.query(setUtc, (setupError) => {
        if (setupError) {
          connection.destroy();
          return done(setupError, connection);
        }
        initialized.add(connection);
        done(null, connection);
      });
    });
  };
  return pool.promise();
}

export async function createMigrationConnection(config: DbConfig = loadDbConfig()): Promise<Connection> {
  const connection = await createConnection({ ...dbOptions(config), multipleStatements: true });
  try {
    await connection.query(setUtc);
    return connection;
  } catch (error) {
    connection.destroy();
    throw error;
  }
}

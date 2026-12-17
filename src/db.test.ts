import { createPool } from "mysql2";
import { createConnection } from "mysql2/promise";
import { beforeEach, expect, it, vi } from "vitest";

import { createDbPool, createMigrationConnection, loadDbConfig } from "./db.js";

vi.mock("mysql2", () => ({ createPool: vi.fn() }));
vi.mock("mysql2/promise", () => ({ createConnection: vi.fn() }));

const config = loadDbConfig({ DB_SSL: "true", DB_SSL_REJECT_UNAUTHORIZED: "true", DB_POOL_SIZE: "2" });
const utc = "SET SESSION time_zone = '+00:00'";
beforeEach(() => vi.resetAllMocks());

function connection() {
  return {
    query: vi.fn((_sql: string, _done: (error: Error | null) => void) => {}),
    destroy: vi.fn(),
  };
}

function fixture() {
  const acquire = vi.fn<(cb: (error: Error | null, conn: ReturnType<typeof connection>) => void) => void>();
  const raw = { getConnection: acquire, promise: vi.fn() };
  vi.mocked(createPool).mockReturnValue(raw as never);
  createDbPool(config);
  expect(raw.promise).toHaveBeenCalledOnce();
  expect(createPool).toHaveBeenCalledWith(expect.objectContaining({
    timezone: "Z", ssl: { rejectUnauthorized: true }, connectionLimit: 2,
  }));
  return { raw, acquire };
}

it("awaits UTC setup on each physical connection, including replacements, before handing it out", () => {
  const { raw, acquire } = fixture();
  const first = connection();
  const second = connection();
  acquire.mockImplementationOnce(cb => cb(null, first))
    .mockImplementationOnce(cb => cb(null, second))
    .mockImplementationOnce(cb => cb(null, first));
  const done = vi.fn();
  raw.getConnection(done);
  raw.getConnection(done);
  expect(done).not.toHaveBeenCalled();
  expect(first.query).toHaveBeenCalledWith(utc, expect.any(Function));
  second.query.mock.calls[0][1](null);
  expect(done).toHaveBeenCalledExactlyOnceWith(null, second);
  first.query.mock.calls[0][1](null);
  raw.getConnection(done);
  expect(done).toHaveBeenCalledTimes(3);
  expect(done).toHaveBeenLastCalledWith(null, first);
  expect(first.query).toHaveBeenCalledOnce();
});

it("never executes application SQL after acquisition or UTC setup fails", () => {
  const { raw, acquire } = fixture();
  const failed = connection();
  const rejected = connection();
  const error = new Error("connection unavailable");
  acquire.mockImplementationOnce(cb => cb(error, failed))
    .mockImplementationOnce(cb => cb(null, rejected));
  const done = vi.fn((err, conn) => { if (!err) conn.query("SELECT 1"); });
  raw.getConnection(done);
  expect(failed.query).not.toHaveBeenCalled();
  raw.getConnection(done);
  rejected.query.mock.calls[0][1](error);
  expect(rejected.destroy).toHaveBeenCalledOnce();
  expect(rejected.query).toHaveBeenCalledExactlyOnceWith(utc, expect.any(Function));
  expect(done.mock.calls.map(([err]) => err)).toEqual([error, error]);
});

it("keeps TLS and multi-statement migration settings and destroys a failed migration connection", async () => {
  const conn = { query: vi.fn(), destroy: vi.fn() };
  vi.mocked(createConnection).mockResolvedValue(conn as never);
  expect(await createMigrationConnection(config)).toBe(conn);
  expect(createConnection).toHaveBeenCalledWith(expect.objectContaining({
    timezone: "Z", ssl: { rejectUnauthorized: true }, multipleStatements: true,
  }));
  expect(conn.query).toHaveBeenCalledExactlyOnceWith(utc);
  expect(conn.destroy).not.toHaveBeenCalled();
  conn.query.mockRejectedValueOnce(new Error("UTC setup failed"));
  await expect(createMigrationConnection(config)).rejects.toThrow("UTC setup failed");
  expect(conn.destroy).toHaveBeenCalledOnce();
});

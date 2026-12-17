import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Pool, RowDataPacket } from "mysql2/promise";

import type { OwnAccessClaims } from "../accessAuth.js";
import { errorResponseSchema } from "./schemas.js";

interface Planning {
  start_time: string;
  end_time: string;
  duration_minutes: number;
}

const defaults: Planning = { start_time: "09:00", end_time: "18:00", duration_minutes: 60 };
const clock = /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/;
const timeSchema = { type: "string", pattern: clock.source };
const fields = {
  start_time: timeSchema,
  end_time: timeSchema,
  duration_minutes: { type: "integer", minimum: 1, maximum: 720 },
};
const response = {
  200: {
    type: "object", required: [...Object.keys(fields), "timezone"],
    properties: { ...fields, timezone: { type: "string" } },
  },
  401: errorResponseSchema,
};

function minutes(value: string): number {
  return Number(value.slice(0, 2)) * 60 + Number(value.slice(3));
}

function isPlanning(value: unknown): value is Planning {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== 3) return false;
  const { start_time, end_time, duration_minutes } = value as Partial<Planning>;
  return typeof start_time === "string" && clock.test(start_time)
    && typeof end_time === "string" && clock.test(end_time)
    && typeof duration_minutes === "number" && Number.isInteger(duration_minutes)
    && duration_minutes >= 1 && duration_minutes <= 720 && duration_minutes <= minutes(end_time) - minutes(start_time);
}

const activeAccount = `FROM users WHERE id = UUID_TO_BIN(?) AND credential_version = ?
  AND status = 'active' AND email_verified_at IS NOT NULL`;

// Hold the account lock through the update so password changes, suspension,
// deletion and profile timezone changes cannot race the authorization check.
async function savePlanning(pool: Pool, claims: OwnAccessClaims, value: Planning | null) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute<RowDataPacket[]>(
      `SELECT timezone ${activeAccount} FOR UPDATE`, [claims.userId, claims.credentialVersion],
    );
    if (!rows[0]) {
      await conn.rollback();
      return null;
    }
    await conn.execute("UPDATE users SET planning = ? WHERE id = UUID_TO_BIN(?)",
      [value === null ? null : JSON.stringify(value), claims.userId]);
    await conn.commit();
    return { ...(value ?? defaults), timezone: rows[0].timezone };
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

export function registerPlanningRoutes(
  app: FastifyInstance, pool: Pool, verifyBearer: (req: FastifyRequest) => Promise<OwnAccessClaims | null>,
) {
  app.get("/account/planning", {
    schema: { tags: ["auth"], summary: "Get personal planning hours in the current account timezone", response },
  }, async (req, reply) => {
    const claims = await verifyBearer(req);
    if (!claims) return reply.code(401).send({ error: "unauthorized" });
    const [rows] = await pool.execute<RowDataPacket[]>(
      `SELECT timezone, planning ${activeAccount}`, [claims.userId, claims.credentialVersion],
    );
    const row = rows[0];
    if (!row) return reply.code(401).send({ error: "unauthorized" });
    const planning = row.planning ?? defaults;
    if (!isPlanning(planning)) throw new Error("Invalid stored planning hours");
    return { ...planning, timezone: row.timezone };
  });

  app.put<{ Body: Planning | { reset: true } }>("/account/planning", {
    schema: {
      tags: ["auth"], summary: "Replace personal planning hours or reset them to the defaults",
      body: {
        type: "object", additionalProperties: false,
        properties: { ...fields, reset: { type: "boolean", enum: [true] } },
        oneOf: [
          { required: Object.keys(fields), maxProperties: 3 },
          { required: ["reset"], maxProperties: 1 },
        ],
      },
      response: { ...response, 400: errorResponseSchema },
    },
    preValidation: async (req, reply) => {
      // Check raw input before Fastify coerces types or strips extra keys.
      const body = req.body;
      if (body && typeof body === "object" && "reset" in body && body.reset === true && Object.keys(body).length === 1) return;
      if (!isPlanning(body)) return reply.code(400).send({ error: "invalid_request" });
    },
  }, async (req, reply) => {
    const claims = await verifyBearer(req);
    if (!claims) return reply.code(401).send({ error: "unauthorized" });
    const result = await savePlanning(pool, claims, "reset" in req.body ? null : req.body);
    if (!result) return reply.code(401).send({ error: "unauthorized" });
    return result;
  });
}

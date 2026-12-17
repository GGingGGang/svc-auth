import { createHash } from "node:crypto";

import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Pool, RowDataPacket } from "mysql2/promise";

import type { OwnAccessClaims } from "../accessAuth.js";
import { errorResponseSchema } from "./schemas.js";

interface Planning {
  start_time: string;
  end_time: string;
  duration_minutes: number;
  weekdays?: number[];
  buffer_minutes?: number;
}

const everyDay = [1, 2, 3, 4, 5, 6, 7];
const defaults = { start_time: "09:00", end_time: "18:00", duration_minutes: 60, weekdays: everyDay, buffer_minutes: 0 };
const clock = /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/;
const timeSchema = { type: "string", pattern: clock.source };
const hours = {
  start_time: timeSchema,
  end_time: timeSchema,
  duration_minutes: { type: "integer", minimum: 1, maximum: 720 },
};
const fields = {
  ...hours,
  buffer_minutes: {
    type: "integer", minimum: 0, maximum: 120,
    description: "Minimum gap in minutes before and after confirmed timed events. Omit on PUT to keep the saved gap.",
  },
  weekdays: {
    type: "array", minItems: 1, maxItems: 7, uniqueItems: true,
    items: { type: "integer", minimum: 1, maximum: 7 },
    description: "ISO weekdays (Monday 1 through Sunday 7). Omit on PUT to keep the saved selection.",
  },
};
const versionPattern = /^[0-9a-f]{64}$/;
const versionField = { type: "string", pattern: versionPattern.source, minLength: 64, maxLength: 64 };
const response = {
  200: {
    type: "object", required: [...Object.keys(fields), "timezone", "version"],
    properties: { ...fields, timezone: { type: "string" }, version: versionField },
  },
  401: errorResponseSchema,
};

function minutes(value: string): number {
  return Number(value.slice(0, 2)) * 60 + Number(value.slice(3));
}

function isPlanning(value: unknown): value is Planning {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).some(key => !Object.hasOwn(fields, key))) return false;
  const { start_time, end_time, duration_minutes, weekdays, buffer_minutes } = value as Partial<Planning>;
  if (buffer_minutes !== undefined && (!Number.isInteger(buffer_minutes)
      || buffer_minutes < fields.buffer_minutes.minimum || buffer_minutes > fields.buffer_minutes.maximum)) return false;
  if (weekdays !== undefined && (!Array.isArray(weekdays) || weekdays.length < 1 || weekdays.length > 7
      || !weekdays.every(day => Number.isInteger(day) && day >= 1 && day <= 7)
      || new Set(weekdays).size !== weekdays.length)) return false;
  return typeof start_time === "string" && clock.test(start_time)
    && typeof end_time === "string" && clock.test(end_time)
    && typeof duration_minutes === "number" && Number.isInteger(duration_minutes)
    && duration_minutes >= 1 && duration_minutes <= 720 && duration_minutes <= minutes(end_time) - minutes(start_time);
}

function readPlanning(stored: unknown) {
  const value = stored ?? defaults;
  if (!isPlanning(value)) throw new Error("Invalid stored planning hours");
  return {
    ...value,
    weekdays: (value.weekdays ?? everyDay).toSorted((a, b) => a - b),
    buffer_minutes: value.buffer_minutes ?? defaults.buffer_minutes,
  };
}

// Explicit order makes the digest independent of MySQL's JSON property order.
function planningVersion(owner: string, timezone: string, plan: Required<Planning>): string {
  const state = [owner, timezone, plan.start_time, plan.end_time, plan.duration_minutes, plan.weekdays, plan.buffer_minutes];
  return createHash("sha256").update(JSON.stringify(state)).digest("hex");
}

function snapshot(owner: string, timezone: string, plan: Required<Planning>) {
  return { ...plan, timezone, version: planningVersion(owner, timezone, plan) };
}

type PlanningUpdate = (Planning | { reset: true }) & { if_version?: string };

function isUpdate(body: unknown): body is PlanningUpdate {
  if (!body || typeof body !== "object" || Array.isArray(body)) return false;
  const { if_version, ...data } = body as Record<string, unknown>;
  if (if_version !== undefined && (typeof if_version !== "string" || !versionPattern.test(if_version))) return false;
  return data.reset === true ? Object.keys(data).length === 1 : isPlanning(data);
}

const activeAccount = `FROM users WHERE id = UUID_TO_BIN(?) AND credential_version = ?
  AND status = 'active' AND email_verified_at IS NOT NULL`;

// Hold the account lock through the update so password changes, suspension,
// deletion and profile timezone changes cannot race the authorization check.
async function savePlanning(pool: Pool, claims: OwnAccessClaims, update: PlanningUpdate) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute<RowDataPacket[]>(
      `SELECT timezone, planning ${activeAccount} FOR UPDATE`, [claims.userId, claims.credentialVersion],
    );
    if (!rows[0]) {
      await conn.rollback();
      return null;
    }
    const { timezone } = rows[0];
    const previous = readPlanning(rows[0].planning);
    const { if_version, ...value } = update;
    if (if_version !== undefined && if_version !== planningVersion(claims.userId, timezone, previous)) {
      await conn.rollback();
      return "planning_changed";
    }
    // Merge only the optional fields omitted by older clients from the locked row.
    const reset = "reset" in value;
    const planning = reset ? defaults : {
      ...value,
      weekdays: value.weekdays?.toSorted((a, b) => a - b) ?? previous.weekdays,
      buffer_minutes: value.buffer_minutes ?? previous.buffer_minutes,
    };
    // Keep old JSON shapes when optional fields are at their defaults.
    const stored = {
      ...planning,
      weekdays: planning.weekdays.length === 7 ? undefined : planning.weekdays,
      buffer_minutes: planning.buffer_minutes === 0 ? undefined : planning.buffer_minutes,
    };
    await conn.execute("UPDATE users SET planning = ? WHERE id = UUID_TO_BIN(?)",
      [reset ? null : JSON.stringify(stored), claims.userId]);
    await conn.commit();
    return snapshot(claims.userId, timezone, planning);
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
    return snapshot(claims.userId, row.timezone, readPlanning(row.planning));
  });

  app.put<{ Body: PlanningUpdate }>("/account/planning", {
    schema: {
      tags: ["auth"], summary: "Replace personal planning hours or reset them to the defaults",
      body: {
        type: "object", additionalProperties: false,
        properties: { ...fields, if_version: versionField, reset: { type: "boolean", enum: [true] } },
        oneOf: [
          { required: Object.keys(hours), not: { required: ["reset"] } },
          { required: ["reset"], maxProperties: 2, anyOf: [{ maxProperties: 1 }, { required: ["if_version"] }] },
        ],
      },
      response: { ...response, 400: errorResponseSchema, 412: errorResponseSchema },
    },
    preValidation: async (req, reply) => {
      // Check raw input before Fastify coerces types or strips extra keys.
      if (!isUpdate(req.body)) return reply.code(400).send({ error: "invalid_request" });
    },
  }, async (req, reply) => {
    const claims = await verifyBearer(req);
    if (!claims) return reply.code(401).send({ error: "unauthorized" });
    const result = await savePlanning(pool, claims, req.body);
    if (!result) return reply.code(401).send({ error: "unauthorized" });
    if (result === "planning_changed") return reply.code(412).send({ error: "planning_changed" });
    return result;
  });
}

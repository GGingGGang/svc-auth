import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Redis } from "ioredis";
import type { Pool } from "mysql2/promise";

import { activeCredentialVersion } from "../accountStatus.js";
import { type OwnAccessClaims, verifyOwnAccessTokenClaims } from "../accessAuth.js";
import type { SigningKey } from "../keys.js";
import { labelSessionForUser, listSessions, loadTokenEnv, revokeOtherSessions, revokeSessionForUser, type TokenEnv } from "../tokens.js";
import { errorResponseSchema } from "./schemas.js";

export interface SessionsRouteOptions {
  pool: Pool;
  redis: Redis;
  signingKey: SigningKey;
  secondaryKey?: SigningKey;
  tokenEnv?: TokenEnv;
}

const labelSchema = { type: "string", minLength: 1, maxLength: 40 } as const;
const nullableLabel = { ...labelSchema, nullable: true } as const;
const familyParams = {
  type: "object", required: ["familyId"], properties: { familyId: { type: "string" } },
} as const;

function parseLabel(body: unknown): string | null | undefined {
  if (!body || typeof body !== "object" || Object.keys(body).length !== 1 || !Object.hasOwn(body, "label")) return undefined;
  const { label } = body as { label: unknown };
  if (label === null) return null;
  // Check before trimming so edge newlines and tabs are rejected too.
  if (typeof label !== "string" || /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(label)) return undefined;
  const trimmed = label.trim();
  return trimmed && [...trimmed].length <= labelSchema.maxLength ? trimmed : undefined;
}

const sessionSchema = {
  type: "object",
  properties: {
    family_id: { type: "string" },
    label: labelSchema,
    created_at: { type: "string" },
    last_active_at: { type: "string" },
    refresh_expires_at: { type: "string", format: "date-time", description: "Sliding refresh family expiry in UTC, when known" },
    is_current: { type: "boolean" },
  },
  required: ["family_id", "created_at", "last_active_at", "is_current"],
} as const;

export async function sessionsRoutes(app: FastifyInstance, opts: SessionsRouteOptions): Promise<void> {
  const { pool, redis, signingKey, secondaryKey } = opts;
  const tokenEnv = opts.tokenEnv ?? loadTokenEnv();

  // Shared bearer-token check for session routes. Replies 401 itself (so
  // callers can just early-return) and returns the authenticated user id.
  async function authenticate(req: FastifyRequest, reply: FastifyReply): Promise<OwnAccessClaims | undefined> {
    const header = req.headers.authorization;
    const token = header?.startsWith("Bearer ") ? header.slice("Bearer ".length) : undefined;
    const claims = token ? await verifyOwnAccessTokenClaims(token, signingKey, secondaryKey, tokenEnv) : null;
    const version = claims ? await activeCredentialVersion(pool, claims.userId) : null;
    if (!claims || version !== claims.credentialVersion) {
      await reply.code(401).send({ error: "unauthorized" });
      return undefined;
    }
    return claims;
  }

  app.get(
    "/sessions",
    {
      schema: {
        tags: ["auth"],
        summary: "List this user's active sessions",
        description:
          "Authorization: Bearer <access-token> 필수. 각 항목은 하나의 로그인(=refresh token family)에 대응한다 — 로그인마다 새 family 가 시작되므로 사실상 '기기' 단위 목록.",
        response: {
          200: {
            type: "object",
            properties: { sessions: { type: "array", items: sessionSchema } },
            required: ["sessions"],
          },
          401: errorResponseSchema,
        },
      },
    },
    async (req, reply) => {
      const identity = await authenticate(req, reply);
      if (!identity) return;
      const sessions = await listSessions(redis, identity.userId, identity.credentialVersion, identity.sessionId);
      return reply.code(200).send({ sessions });
    },
  );

  app.post("/sessions/revoke-others", {
    schema: {
      tags: ["auth"], summary: "Revoke all other sessions", response: { 204: { type: "null" }, 401: errorResponseSchema, 409: errorResponseSchema },
    },
  }, async (req, reply) => {
    const identity = await authenticate(req, reply);
    if (!identity) return;
    if (!identity.sessionId) return reply.code(409).send({ error: "session_identity_missing" });
    await revokeOtherSessions(redis, identity.userId, identity.sessionId, identity.credentialVersion);
    return reply.code(204).send();
  });

  app.patch<{ Params: { familyId: string }; Body: { label: string | null } }>("/sessions/:familyId", {
    schema: {
      tags: ["auth"], summary: "Set or clear a personal label for an active session",
      params: familyParams,
      body: {
        type: "object", required: ["label"], additionalProperties: false,
        properties: { label: nullableLabel },
      },
      response: {
        200: {
          type: "object", required: ["family_id", "label"],
          properties: { family_id: { type: "string" }, label: nullableLabel },
        },
        400: errorResponseSchema, 401: errorResponseSchema, 404: errorResponseSchema,
      },
    },
    // Fastify's default validator can coerce values or drop unknown fields.
    preValidation: async (req, reply) => {
      const label = parseLabel(req.body);
      if (label === undefined) return reply.code(400).send({ error: "invalid_request" });
      req.body = { label };
    },
  }, async (req, reply) => {
    const identity = await authenticate(req, reply);
    if (!identity) return;
    const { familyId } = req.params;
    const { label } = req.body;
    if (!await labelSessionForUser(redis, identity.userId, familyId, identity.credentialVersion, label)) {
      return reply.code(404).send({ error: "not_found" });
    }
    return reply.code(200).send({ family_id: familyId, label });
  });

  app.delete<{ Params: { familyId: string } }>(
    "/sessions/:familyId",
    {
      schema: {
        tags: ["auth"],
        summary: "Force logout one session",
        description:
          "Authorization: Bearer <access-token> 필수. 해당 family 의 refresh 토큰 전체를 폐기 — /logout 과 동일한 폐기 메커니즘을 " +
          "특정 refresh 토큰 없이(다른 기기를 향해) 호출할 수 있게 한 것. 호출자 소유가 아닌 family_id 는 404 (존재 여부 미노출). " +
          "이미 발급된 access 토큰은 JWKS 전용 검증(../PLAN.md §13 정정 #6) 특성상 즉시 무효화되지 않고 잔여 TTL 만큼 유효하다.",
        params: familyParams,
        response: {
          204: { type: "null", description: "폐기 완료" },
          401: errorResponseSchema,
          404: errorResponseSchema,
        },
      },
    },
    async (req, reply) => {
      const identity = await authenticate(req, reply);
      if (!identity) return;
      const revoked = await revokeSessionForUser(redis, identity.userId, req.params.familyId, identity.credentialVersion);
      if (!revoked) {
        return reply.code(404).send({ error: "not_found" });
      }
      return reply.code(204).send();
    },
  );
}

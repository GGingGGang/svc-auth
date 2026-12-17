import { RedisContainer, type StartedRedisContainer } from "@testcontainers/redis";
import { Redis } from "ioredis";
import type { Pool } from "mysql2/promise";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import type { SigningKey } from "../keys.js";
import { buildApp } from "../router.js";
import { generateTestSigningKey } from "../test-support/signing-key.js";
import {
  issueTokenPair, listSessions, refreshTokenOwner, revokeAllUserSessions, revokeOtherSessions,
  revokeSessionForUser, revokeSessionsBeforeVersion, rotateRefreshToken, signAccessToken, type TokenEnv,
} from "../tokens.js";

// Stub the active account version query. Real logins
// are simulated with issueTokenPair() directly rather than going through
// /login, which would need a real users row (MySQL) this test has no
// reason to stand up.
const stubPool = { query: async () => [[{ credential_version: 0 }], []] } as unknown as Pool;
const tokenEnv: TokenEnv = { issuer: "auth.test", accessTtlSeconds: 3600, refreshTtlSeconds: 1_209_600 };

describe("session management (GET/PATCH/DELETE /sessions)", () => {
  let redisContainer: StartedRedisContainer;
  let redis: Redis;
  let signingKey: SigningKey;
  let app: ReturnType<typeof buildApp>;

  beforeAll(async () => {
    redisContainer = await new RedisContainer("redis:7").start();
    redis = new Redis({ host: redisContainer.getHost(), port: redisContainer.getPort(), db: 0 });
    signingKey = await generateTestSigningKey();

    app = buildApp({ pool: stubPool, redis, signingKey, tokenEnv });
    await app.ready();
  }, 120_000);

  beforeEach(async () => {
    await redis.flushdb();
  });

  afterAll(async () => {
    await app.close();
    redis.disconnect();
    await redisContainer.stop();
  });

  function bearer(userId: string): Promise<string> {
    return signAccessToken(userId, signingKey, tokenEnv).then((r) => r.token);
  }

  it("keeps a live family revocable after GET /sessions loses its metadata without touching foreign sessions", async () => {
    const issue = (familyId: string, userId = "alice") =>
      issueTokenPair({ redis, signingKey, tokenEnv, userId, familyId });
    const current = await issue("current");
    const visible = await issue("visible");
    const hidden = await issue("hidden");
    const foreign = await issue("foreign", "bob");
    const foreignHidden = await issue("foreign-hidden", "bob");
    await redis.del("auth:session:hidden", "auth:session:foreign-hidden");
    await redis.sadd("auth:userfam:alice", "foreign", "foreign-hidden", "expired");
    await redis.pexpire("auth:rtfam:hidden", 60_000);
    const headers = { authorization: `Bearer ${current.accessToken}` };
    const listed = await app.inject({ method: "GET", url: "/sessions", headers });
    expect(listed.statusCode).toBe(200);
    expect(listed.json().sessions.map((s: { family_id: string }) => s.family_id).sort()).toEqual(["current", "visible"]);
    expect((await redis.smembers("auth:userfam:alice")).sort()).toEqual(["current", "hidden", "visible"]);
    expect(await redis.exists("auth:session:hidden")).toBe(0);
    const ttl = await redis.pttl("auth:rtfam:hidden");
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(60_000);

    const revoked = await app.inject({ method: "POST", url: "/sessions/revoke-others", headers });
    expect(revoked.statusCode).toBe(204);
    expect(await redis.smembers("auth:userfam:alice")).toEqual(["current"]);
    expect((await redis.smembers("auth:userfam:bob")).sort()).toEqual(["foreign", "foreign-hidden"]);
    const refresh = async (pair: typeof current) => (await app.inject({
      method: "POST", url: "/refresh", payload: { refresh_token: pair.refreshToken },
    })).statusCode;
    expect(await refresh(hidden)).toBe(401);
    expect(await refresh(visible)).toBe(401);
    expect(await refresh(current)).toBe(200);
    expect(await refresh(foreign)).toBe(200);
    expect(await refresh(foreignHidden)).toBe(200);
  });

  it.each(["all", "before", "others"])("scopes %s cleanup to owned families even with stale index entries", async mode => {
    const issue = (familyId: string, userId = "alice", credentialVersion = 0) =>
      issueTokenPair({ redis, signingKey, tokenEnv, userId, familyId, credentialVersion });
    const own = await issue("own");
    const orphan = await issue("orphan");
    const newer = await issue("newer", "alice", 1);
    const current = await issue("current");
    const foreign = await issue("foreign", "bob");
    const foreignOrphan = await issue("foreign-orphan", "bob");
    await redis.del("auth:session:orphan", "auth:session:newer", "auth:session:foreign-orphan");
    await redis.sadd("auth:userfam:alice", "foreign", "foreign-orphan", "expired");
    const cleanup = () => mode === "all" ? revokeAllUserSessions(redis, "alice")
      : mode === "before" ? revokeSessionsBeforeVersion(redis, "alice", 1)
      : revokeOtherSessions(redis, "alice", "current", 0);

    const count = await cleanup();
    if (mode !== "all") expect(count).toBe(mode === "before" ? 3 : 2);
    const retry = await cleanup();
    if (mode !== "all") expect(retry).toBe(0);
    expect((await redis.smembers("auth:userfam:alice")).sort()).toEqual(
      mode === "all" ? [] : mode === "before" ? ["newer"] : ["current", "newer"],
    );
    expect((await redis.smembers("auth:userfam:bob")).sort()).toEqual(["foreign", "foreign-orphan"]);
    expect(await redis.exists("auth:session:foreign")).toBe(1);
    const valid = async (pair: typeof own) =>
      (await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: pair.refreshToken })).ok;
    expect(await valid(own)).toBe(false);
    expect(await valid(orphan)).toBe(false);
    expect(await valid(current)).toBe(mode === "others");
    expect(await valid(newer)).toBe(mode !== "all");
    expect(await valid(foreign)).toBe(true);
    expect(await valid(foreignOrphan)).toBe(true);
  });

  it("surfaces Redis failures and retains the pending index entry for a cleanup retry", async () => {
    const userId = "retry-owner";
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId, familyId: "retry" });
    const family = "auth:rtfam:retry";
    await redis.rename(family, "backup");
    await redis.set(family, "wrong-type");
    await expect(revokeAllUserSessions(redis, userId)).rejects.toThrow(/WRONGTYPE/i);
    expect(await redis.sismember("auth:userfam:retry-owner", "retry")).toBe(1);
    await redis.rename("backup", family);
    await revokeAllUserSessions(redis, userId);
    expect(await refreshTokenOwner(redis, pair.refreshToken)).toBeNull();
    expect(await redis.exists("auth:userfam:retry-owner", "auth:session:retry", family)).toBe(0);
  });

  it("requires a bearer token", async () => {
    const response = await app.inject({ method: "GET", url: "/sessions" });
    expect(response.statusCode).toBe(401);
  });

  it("labels a legacy session without touching activity or expiry, preserves it on rotation and clears it", async () => {
    const userId = "label-owner";
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId });
    const { familyId } = (await refreshTokenOwner(redis, pair.refreshToken))!;
    const headers = { authorization: `Bearer ${pair.accessToken}` };
    const patch = (label: string | null) => app.inject({
      method: "PATCH", url: `/sessions/${familyId}`, headers, payload: { label },
    });
    const get = async () => (await app.inject({ method: "GET", url: "/sessions", headers })).json().sessions[0];
    const session = `auth:session:${familyId}`;
    const meta = JSON.parse((await redis.get(session))!);
    delete meta.credential_version;
    await redis.set(session, JSON.stringify(meta), "PX", 60_000);
    const keys = [session, `auth:rtfam:${familyId}`, `auth:userfam:${userId}`];
    const expiries = () => Promise.all(keys.map(key => redis.call("PEXPIRETIME", key)));
    const before = await expiries();
    expect(await get()).not.toHaveProperty("label");
    expect((await patch("  내 기기 📱  ")).json()).toEqual({ family_id: familyId, label: "내 기기 📱" });
    expect(await expiries()).toEqual(before);
    expect(await get()).toMatchObject({ last_active_at: meta.last_active_at, label: "내 기기 📱", is_current: true });
    expect((await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: pair.refreshToken })).ok).toBe(true);
    expect(await get()).toMatchObject({ label: "내 기기 📱", created_at: meta.created_at });
    expect((await patch(null)).json()).toEqual({ family_id: familyId, label: null });
    expect(await get()).not.toHaveProperty("label");
    await Promise.all([patch("기기"), revokeSessionForUser(redis, userId, familyId)]);
    expect((await patch("재시도")).statusCode).toBe(404);
    expect(await redis.exists(session)).toBe(0);
  });

  it("hides foreign, stale, missing and expired families from label writes", async () => {
    const userId = "alice";
    const headers = { authorization: `Bearer ${await bearer(userId)}` };
    const denied = async (id: string) => {
      const response = await app.inject({ method: "PATCH", url: `/sessions/${id}`, headers, payload: { label: "private" } });
      expect(response.statusCode).toBe(404);
      expect(response.json()).toEqual({ error: "not_found" });
    };
    await denied("missing");
    for (const [id, owner, version] of [["foreign", "bob", 0], ["new", userId, 1], ["expired", userId, 0]] as const) {
      await issueTokenPair({ redis, signingKey, tokenEnv, userId: owner, familyId: id, credentialVersion: version });
      const key = `auth:session:${id}`;
      const before = await redis.get(key);
      if (id === "foreign") await redis.sadd("auth:userfam:alice", id);
      if (id === "expired") {
        await redis.persist(`auth:rtfam:${id}`);
        await denied(id);
        await redis.pexpire(`auth:rtfam:${id}`, 0);
      }
      await denied(id);
      expect(await redis.get(key)).toBe(before);
    }
  });

  it("lists only the caller's own sessions, one per login", async () => {
    const userId = "user-a";
    await issueTokenPair({ redis, signingKey, tokenEnv, userId }); // login 1
    await issueTokenPair({ redis, signingKey, tokenEnv, userId }); // login 2
    await issueTokenPair({ redis, signingKey, tokenEnv, userId: "user-b" }); // someone else's login

    const response = await app.inject({
      method: "GET",
      url: "/sessions",
      headers: { authorization: `Bearer ${await bearer(userId)}` },
    });
    expect(response.statusCode).toBe(200);

    const body = response.json() as { sessions: Array<{ family_id: string; created_at: string; last_active_at: string }> };
    expect(body.sessions).toHaveLength(2);
    expect(body.sessions.every((s) => typeof s.family_id === "string" && s.family_id.length > 0)).toBe(true);
  });

  it("reads the family's sliding TTL, tolerates a missing TTL and prunes a vanished family", async () => {
    const userId = "sliding";
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId });
    const { familyId } = (await refreshTokenOwner(redis, pair.refreshToken))!;
    const family = `auth:rtfam:${familyId}`;
    await redis.pexpire(family, 60_000);
    const before = (await listSessions(redis, userId))[0]!;
    expect(Math.abs(Date.parse(before.refresh_expires_at!) - Number(await redis.call("PEXPIRETIME", family)))).toBeLessThan(100);
    const rotation = await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: pair.refreshToken });
    expect(rotation.ok).toBe(true);
    const after = (await listSessions(redis, userId))[0]!;
    expect(after.created_at).toBe(before.created_at);
    expect(Date.parse(after.refresh_expires_at!)).toBeGreaterThan(Date.parse(before.refresh_expires_at!));
    expect(Math.abs(Date.parse(after.refresh_expires_at!) - Number(await redis.call("PEXPIRETIME", family)))).toBeLessThan(100);
    await redis.persist(family);
    expect((await listSessions(redis, userId))[0]).not.toHaveProperty("refresh_expires_at");
    await redis.del(family);
    expect(await listSessions(redis, userId)).toEqual([]);
    expect(await redis.scard(`auth:userfam:${userId}`)).toBe(0);
  });

  it("never lists or revokes a foreign family through a stale user index", async () => {
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId: "owner" });
    const { familyId } = (await refreshTokenOwner(redis, pair.refreshToken))!;
    for (const version of [0, 1]) {
      await redis.sadd("auth:userfam:other", familyId);
      expect(await listSessions(redis, "other", version)).toEqual([]);
      expect(await redis.scard("auth:userfam:other")).toBe(0);
    }
    expect(await listSessions(redis, "owner")).toHaveLength(1);
    expect((await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: pair.refreshToken })).ok).toBe(true);
  });

  it("a refresh rotation does not create a second session for the same login", async () => {
    const userId = "user-c";
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId });

    const rotated = await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: pair.refreshToken });
    expect(rotated.ok).toBe(true);

    const response = await app.inject({
      method: "GET",
      url: "/sessions",
      headers: { authorization: `Bearer ${await bearer(userId)}` },
    });
    const body = response.json() as { sessions: unknown[] };
    expect(body.sessions).toHaveLength(1);
  });

  it("force logout revokes the target session and its refresh token stops working", async () => {
    const userId = "user-d";
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId });

    const listResponse = await app.inject({
      method: "GET",
      url: "/sessions",
      headers: { authorization: `Bearer ${await bearer(userId)}` },
    });
    const { sessions } = listResponse.json() as { sessions: Array<{ family_id: string }> };
    expect(sessions).toHaveLength(1);
    const familyId = sessions[0]?.family_id;

    const deleteResponse = await app.inject({
      method: "DELETE",
      url: `/sessions/${familyId}`,
      headers: { authorization: `Bearer ${await bearer(userId)}` },
    });
    expect(deleteResponse.statusCode).toBe(204);

    const afterListResponse = await app.inject({
      method: "GET",
      url: "/sessions",
      headers: { authorization: `Bearer ${await bearer(userId)}` },
    });
    expect((afterListResponse.json() as { sessions: unknown[] }).sessions).toHaveLength(0);

    const rotateAfterRevoke = await rotateRefreshToken({
      redis,
      signingKey,
      tokenEnv,
      refreshToken: pair.refreshToken,
    });
    expect(rotateAfterRevoke.ok).toBe(false);
  });

  it("cannot force-logout another user's session (404, no existence leak)", async () => {
    const owner = "user-e";
    const attacker = "user-f";
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId: owner });

    const listResponse = await app.inject({
      method: "GET",
      url: "/sessions",
      headers: { authorization: `Bearer ${await bearer(owner)}` },
    });
    const { sessions } = listResponse.json() as { sessions: Array<{ family_id: string }> };
    const familyId = sessions[0]?.family_id;

    const deleteResponse = await app.inject({
      method: "DELETE",
      url: `/sessions/${familyId}`,
      headers: { authorization: `Bearer ${await bearer(attacker)}` },
    });
    expect(deleteResponse.statusCode).toBe(404);

    // still usable — the attacker's failed attempt must not have revoked it.
    const stillValid = await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: pair.refreshToken });
    expect(stillValid.ok).toBe(true);
  });

  it("marks the JWT sid as current and revokes only other sessions", async () => {
    const userId = "user-current";
    const current = await issueTokenPair({ redis, signingKey, tokenEnv, userId });
    const other = await issueTokenPair({ redis, signingKey, tokenEnv, userId });
    const currentOwner = await refreshTokenOwner(redis, current.refreshToken);
    const currentAccess = await signAccessToken(userId, signingKey, tokenEnv, 0, currentOwner!.familyId);

    const listed = await app.inject({ method: "GET", url: "/sessions", headers: { authorization: `Bearer ${currentAccess.token}` } });
    const sessions = (listed.json() as { sessions: Array<{ family_id: string; is_current: boolean }> }).sessions;
    expect(sessions.filter((s) => s.is_current).map((s) => s.family_id)).toEqual([currentOwner!.familyId]);

    const revoked = await app.inject({ method: "POST", url: "/sessions/revoke-others", headers: { authorization: `Bearer ${currentAccess.token}` } });
    expect(revoked.statusCode).toBe(204);
    expect((await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: current.refreshToken })).ok).toBe(true);
    expect((await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: other.refreshToken })).ok).toBe(false);
  });

  it("requires a re-login before revoke-others for legacy JWTs without sid", async () => {
    const userId = "user-no-sid";
    const pair = await issueTokenPair({ redis, signingKey, tokenEnv, userId });
    const response = await app.inject({ method: "POST", url: "/sessions/revoke-others", headers: { authorization: `Bearer ${await bearer(userId)}` } });
    expect(response.statusCode).toBe(409);
    expect((await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: pair.refreshToken })).ok).toBe(true);
  });

  it("prunes stale-version sessions without deleting a newer login created during cleanup", async () => {
    const userId = "user-versioned";
    const stale = await issueTokenPair({ redis, signingKey, tokenEnv, userId, credentialVersion: 0 });
    const current = await issueTokenPair({ redis, signingKey, tokenEnv, userId, credentialVersion: 1 });

    const oldView = await listSessions(redis, userId, 0);
    expect(oldView).toHaveLength(1); // a concurrent old request cannot see the newer family id
    const currentOwner = await refreshTokenOwner(redis, current.refreshToken);
    expect(currentOwner).not.toBeNull();
    expect(await revokeSessionForUser(redis, userId, currentOwner!.familyId, 0)).toBe(false);

    const sessions = await listSessions(redis, userId, 1);
    expect(sessions).toHaveLength(1);
    expect((await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: stale.refreshToken })).ok).toBe(false);
    expect((await rotateRefreshToken({ redis, signingKey, tokenEnv, refreshToken: current.refreshToken })).ok).toBe(true);
  });
});

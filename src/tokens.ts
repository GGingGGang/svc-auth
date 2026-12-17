import { createHash, randomBytes, randomUUID } from "node:crypto";

import type { Redis } from "ioredis";
import { SignJWT } from "jose";

import type { SigningKey } from "./keys.js";

export interface TokenEnv {
  issuer: string;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
}

export function loadTokenEnv(env: NodeJS.ProcessEnv = process.env): TokenEnv {
  return {
    issuer: env.JWT_ISSUER ?? "auth.local",
    accessTtlSeconds: Number(env.ACCESS_TTL ?? 3600),
    refreshTtlSeconds: Number(env.REFRESH_TTL ?? 1209600),
  };
}

const ACCESS_SCOPE = "read:schedules write:schedules";

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

interface RefreshRecord {
  user_id: string;
  family_id: string;
  issued_at: string;
  consumed: boolean;
  credential_version: number;
}

export interface SessionSummary {
  family_id: string;
  label?: string;
  created_at: string;
  last_active_at: string;
  is_current: boolean;
  refresh_expires_at?: string;
}

function refreshKey(hash: string): string {
  return `auth:refresh:${hash}`;
}

function familyKey(familyId: string): string {
  return `auth:rtfam:${familyId}`;
}

function sessionKey(familyId: string): string {
  return `auth:session:${familyId}`;
}

// userFamKey is the reverse index (user -> its families) GET/DELETE
// /sessions need — nothing else in this file required looking up "all of a
// user's families" before 5M.
function userFamKey(userId: string): string {
  return `auth:userfam:${userId}`;
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export async function signAccessToken(
  userId: string,
  signingKey: SigningKey,
  tokenEnv: TokenEnv,
  credentialVersion = 0,
  sessionId?: string,
): Promise<{ token: string; expiresIn: number }> {
  const now = Math.floor(Date.now() / 1000);
  const exp = now + tokenEnv.accessTtlSeconds;

  const token = await new SignJWT({ scope: ACCESS_SCOPE, credential_version: credentialVersion, ...(sessionId ? { sid: sessionId } : {}) })
    .setProtectedHeader({ alg: "ES256", kid: signingKey.kid })
    .setIssuer(tokenEnv.issuer)
    .setSubject(userId)
    .setAudience(["core", "notify"])
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .setJti(randomUUID())
    .sign(signingKey.privateKey);

  return { token, expiresIn: tokenEnv.accessTtlSeconds };
}

// Start the refresh token, family and metadata on the same Redis clock tick,
// as ROTATE_LUA does. Separate EXPIRE calls can outlive the token itself.
const ISSUE_LUA = `
local record = cjson.decode(ARGV[1])
local raw = redis.call('GET', KEYS[3])
local createdAt = record.issued_at
local label
if raw then
  local session = cjson.decode(raw)
  if session.user_id ~= record.user_id then return redis.error_reply('family owner mismatch') end
  createdAt = session.created_at
  label = session.label
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
redis.call('SADD', KEYS[2], ARGV[3])
redis.call('EXPIRE', KEYS[2], ARGV[2])
redis.call('SET', KEYS[3], cjson.encode({user_id=record.user_id, created_at=createdAt, last_active_at=record.issued_at, credential_version=record.credential_version, label=label}), 'EX', ARGV[2])
redis.call('SADD', KEYS[4], record.family_id)
redis.call('EXPIRE', KEYS[4], ARGV[2])
return 1
`;

export interface IssueTokenPairParams {
  redis: Redis;
  signingKey: SigningKey;
  tokenEnv: TokenEnv;
  userId: string;
  familyId?: string;
  credentialVersion?: number;
}

// Fresh login starts a new family; rotation (rotateRefreshToken below) reuses
// the caller's familyId so every descendant token stays revocable as a unit.
export async function issueTokenPair(params: IssueTokenPairParams): Promise<TokenPair> {
  const { redis, signingKey, tokenEnv, userId } = params;
  const credentialVersion = params.credentialVersion ?? 0;
  const familyId = params.familyId ?? randomUUID();
  const refreshToken = randomBytes(32).toString("base64url");
  const hash = hashToken(refreshToken);
  const now = new Date().toISOString();

  const record: RefreshRecord = { user_id: userId, family_id: familyId, issued_at: now, consumed: false, credential_version: credentialVersion };
  await redis.eval(ISSUE_LUA, 4, refreshKey(hash), familyKey(familyId), sessionKey(familyId),
    userFamKey(userId), JSON.stringify(record), tokenEnv.refreshTtlSeconds, hash);

  const access = await signAccessToken(userId, signingKey, tokenEnv, credentialVersion, familyId);
  return { accessToken: access.token, refreshToken, expiresIn: access.expiresIn };
}

export type RefreshResult =
  | { ok: true; pair: TokenPair }
  | { ok: false; reason: "invalid" | "reuse_detected" };

export interface RotateRefreshTokenParams {
  redis: Redis;
  signingKey: SigningKey;
  tokenEnv: TokenEnv;
  refreshToken: string;
}

export async function refreshTokenOwner(redis: Redis, refreshToken: string): Promise<{ userId: string; familyId: string; credentialVersion: number } | null> {
  const raw = await redis.get(refreshKey(hashToken(refreshToken)));
  if (!raw) return null;
  const record = JSON.parse(raw) as RefreshRecord;
  const credentialVersion = record.credential_version ?? 0;
  if (!Number.isSafeInteger(credentialVersion) || credentialVersion < 0) return null;
  return { userId: record.user_id, familyId: record.family_id, credentialVersion };
}

// Consume and issue in one Redis turn: a concurrent reuse cannot revoke the
// family between those writes and leave a newly issued token alive.
const ROTATE_LUA = `
local raw = redis.call('GET', KEYS[1])
if not raw then return {0} end
local record = cjson.decode(raw)
local credentialVersion = record.credential_version
if credentialVersion == nil then credentialVersion = 0 end
if type(credentialVersion) ~= 'number' or credentialVersion < 0 or credentialVersion % 1 ~= 0 or credentialVersion > 9007199254740991 then return {0} end
local family = 'auth:rtfam:' .. record.family_id
local session = 'auth:session:' .. record.family_id
local index = 'auth:userfam:' .. record.user_id
if redis.call('SISMEMBER', family, ARGV[1]) == 0 then return {0} end
if record.consumed then
  for _, member in ipairs(redis.call('SMEMBERS', family)) do
    redis.call('DEL', 'auth:refresh:' .. member)
  end
  redis.call('DEL', family, session)
  redis.call('SREM', index, record.family_id)
  return {2}
end
record.consumed = true
redis.call('SET', KEYS[1], cjson.encode(record), 'KEEPTTL')
redis.call('SET', KEYS[2], cjson.encode({user_id=record.user_id, family_id=record.family_id, issued_at=ARGV[3], consumed=false, credential_version=credentialVersion}), 'EX', ARGV[2])
redis.call('SADD', family, ARGV[4])
redis.call('EXPIRE', family, ARGV[2])
local sessionRaw = redis.call('GET', session)
local previous = sessionRaw and cjson.decode(sessionRaw)
local metadata = {user_id=record.user_id, created_at=ARGV[3], last_active_at=ARGV[3], credential_version=credentialVersion}
if previous and previous.user_id == record.user_id then
  metadata.created_at = previous.created_at or ARGV[3]
  metadata.label = previous.label
end
redis.call('SET', session, cjson.encode(metadata), 'EX', ARGV[2])
redis.call('SADD', index, record.family_id)
redis.call('EXPIRE', index, ARGV[2])
return {1, record.user_id, credentialVersion, record.family_id}
`;

// One-time use: the record is marked consumed (not deleted outright) so a
// second attempt with the same token is recognizable as reuse rather than
// looking identical to an unknown/expired token — that recognition is what
// lets reuse trigger a full family revocation instead of a plain 401.
export async function rotateRefreshToken(params: RotateRefreshTokenParams): Promise<RefreshResult> {
  const { redis, signingKey, tokenEnv, refreshToken } = params;
  const hash = hashToken(refreshToken);
  const nextToken = randomBytes(32).toString("base64url");
  const nextHash = hashToken(nextToken);
  const result = await redis.eval(
    ROTATE_LUA, 2, refreshKey(hash), refreshKey(nextHash),
    hash, tokenEnv.refreshTtlSeconds, new Date().toISOString(), nextHash,
  ) as [number, string?, number?, string?];
  if (result[0] !== 1) {
    return { ok: false, reason: result[0] === 2 ? "reuse_detected" : "invalid" };
  }
  const credentialVersion = result[2] ?? 0;
  const access = await signAccessToken(result[1]!, signingKey, tokenEnv, credentialVersion, result[3]);
  return { ok: true, pair: { accessToken: access.token, refreshToken: nextToken, expiresIn: access.expiresIn } };
}

// revokeFamily looks the session up by familyId (rather than requiring
// callers to already know the owning user_id) so /logout and /refresh's
// reuse-detection path — neither of which touched the session index before
// 5M — didn't need to change.
export async function revokeFamily(redis: Redis, familyId: string): Promise<void> {
  await redis.eval(`
    local session = redis.call('GET', KEYS[2])
    for _, member in ipairs(redis.call('SMEMBERS', KEYS[1])) do
      redis.call('DEL', 'auth:refresh:' .. member)
    end
    redis.call('DEL', KEYS[1], KEYS[2])
    if session then redis.call('SREM', 'auth:userfam:' .. cjson.decode(session).user_id, ARGV[1]) end
  `, 2, familyKey(familyId), sessionKey(familyId), familyId);
}

export async function logoutByRefreshToken(redis: Redis, refreshToken: string): Promise<void> {
  const hash = hashToken(refreshToken);
  const raw = await redis.get(refreshKey(hash));
  if (!raw) return;

  const record = JSON.parse(raw) as RefreshRecord;
  await revokeFamily(redis, record.family_id);
}

// A missing session key does not invalidate refresh tokens. Keep their
// family reachable for bulk revocation without recreating metadata or TTLs.
const REFRESH_FAMILY_RECORD_LUA = `
local function refreshFamilyRecord(id, family)
  local members = redis.call('SMEMBERS', family)
  for _, member in ipairs(members) do
    local token = redis.call('GET', 'auth:refresh:' .. member)
    if token then
      local refresh = cjson.decode(token)
      if refresh.family_id == id then return refresh, members end
    end
  end
  return nil, members
end
`;

// Snapshot ownership, metadata and family expiry in the same Redis turn as
// cleanup. Never revoke a foreign or newer login from a stale reverse index.
const LIST_SESSIONS_LUA = `
${REFRESH_FAMILY_RECORD_LUA}
local now = redis.call('TIME')
local nowMs = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000)
local requested = tonumber(ARGV[2])
local rows = {}
for _, id in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  local key = 'auth:session:' .. id
  local raw = redis.call('GET', key)
  local session = raw and cjson.decode(raw)
  if not session then
    local refresh = refreshFamilyRecord(id, 'auth:rtfam:' .. id)
    if not refresh or refresh.user_id ~= ARGV[1] then
      redis.call('SREM', KEYS[1], id)
    end
  elseif session.user_id ~= ARGV[1] then
    redis.call('SREM', KEYS[1], id)
  else
    local family = 'auth:rtfam:' .. id
    local version = session.credential_version
    if version == nil then version = 0 end
    if type(version) ~= 'number' or version % 1 ~= 0 or version > 9007199254740991 or version < requested then
      for _, member in ipairs(redis.call('SMEMBERS', family)) do
        redis.call('DEL', 'auth:refresh:' .. member)
      end
      redis.call('DEL', family, key)
      redis.call('SREM', KEYS[1], id)
    elseif version == requested then
      local ttl = redis.call('PTTL', family)
      if ttl == -2 or ttl == 0 then
        redis.call('SREM', KEYS[1], id)
      else
        table.insert(rows, {id, session.created_at, session.last_active_at, ttl > 0 and nowMs + ttl or -1, session.label})
      end
    end
  end
end
return rows
`;

export async function listSessions(redis: Redis, userId: string, credentialVersion = 0, currentSessionId?: string): Promise<SessionSummary[]> {
  const rows = await redis.eval(LIST_SESSIONS_LUA, 1, userFamKey(userId), userId, credentialVersion) as
    Array<[string, string, string, number, string?]>;
  const sessions = rows.map(([family_id, created_at, last_active_at, expiresAt, label]) => ({
    family_id, created_at, last_active_at, is_current: family_id === currentSessionId,
    ...(typeof label === "string" ? { label } : {}),
    ...(expiresAt > 0 && expiresAt <= 8.64e15 ? { refresh_expires_at: new Date(expiresAt).toISOString() } : {}),
  }));
  return sessions.sort((a, b) => b.last_active_at.localeCompare(a.last_active_at));
}

// Check the live family and update only its metadata in one turn. Empty
// strings are invalid labels, so the empty argument unambiguously clears it.
const LABEL_SESSION_LUA = `
if redis.call('SISMEMBER', KEYS[3], ARGV[2]) == 0 then return 0 end
if redis.call('PTTL', KEYS[1]) <= 0 or redis.call('PTTL', KEYS[2]) <= 0 then return 0 end
local raw = redis.call('GET', KEYS[2])
if not raw then return 0 end
local session = cjson.decode(raw)
local version = session.credential_version
if version == nil then version = 0 end
if session.user_id ~= ARGV[1] or version ~= tonumber(ARGV[3]) then return 0 end
session.label = ARGV[4] ~= '' and ARGV[4] or nil
return redis.call('SET', KEYS[2], cjson.encode(session), 'XX', 'KEEPTTL') and 1 or 0
`;

export async function labelSessionForUser(
  redis: Redis, userId: string, familyId: string, credentialVersion: number, label: string | null,
): Promise<boolean> {
  const updated = await redis.eval(LABEL_SESSION_LUA, 3, familyKey(familyId), sessionKey(familyId),
    userFamKey(userId), userId, familyId, credentialVersion, label ?? "");
  return Number(updated) === 1;
}

// The reverse index is a lookup hint, not proof of ownership. Session metadata
// can expire independently; all refresh records in a family share its owner
// and credential version. Check and clean up in the same Redis turn.
const REVOKE_INDEXED_LUA = `
${REFRESH_FAMILY_RECORD_LUA}
local owner, mode, version, keep = ARGV[1], ARGV[2], tonumber(ARGV[3]), ARGV[4]
local function shouldRevoke(record)
  if mode == 'all' then return true end
  local v = record.credential_version
  if v == nil then v = 0 end
  if mode == 'before' then return type(v) ~= 'number' or v < version end
  return type(v) == 'number' and v <= version
end

local revoked = 0
for _, id in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  if mode ~= 'others' or id ~= keep then
    local sessionKey = 'auth:session:' .. id
    local family = 'auth:rtfam:' .. id
    local raw = redis.call('GET', sessionKey)
    local record = raw and cjson.decode(raw)
    local members
    if not record then
      record, members = refreshFamilyRecord(id, family)
    end
    if not record or record.user_id ~= owner then
      redis.call('SREM', KEYS[1], id)
    elseif shouldRevoke(record) then
      for _, member in ipairs(members or redis.call('SMEMBERS', family)) do
        redis.call('DEL', 'auth:refresh:' .. member)
      end
      redis.call('DEL', family, sessionKey)
      redis.call('SREM', KEYS[1], id)
      revoked = revoked + 1
    end
  end
end
return revoked
`;

export async function revokeOtherSessions(redis: Redis, userId: string, currentSessionId: string | undefined, credentialVersion: number): Promise<number> {
  if (!currentSessionId) return 0;
  return Number(await redis.eval(REVOKE_INDEXED_LUA, 1, userFamKey(userId), userId, "others", credentialVersion, currentSessionId));
}

export async function revokeSessionsBeforeVersion(redis: Redis, userId: string, credentialVersion: number): Promise<number> {
  return Number(await redis.eval(REVOKE_INDEXED_LUA, 1, userFamKey(userId), userId, "before", credentialVersion));
}

export async function revokeAllUserSessions(redis: Redis, userId: string): Promise<void> {
  await redis.eval(REVOKE_INDEXED_LUA, 1, userFamKey(userId), userId, "all", 0);
}

// revokeSessionForUser backs DELETE /sessions/:familyId ("개별 폐기" /
// force logout). Ownership is checked via the reverse index before
// revoking — a familyId that exists but belongs to someone else returns
// false so the route can 404 without leaking whether the id exists at all.
export async function revokeSessionForUser(
  redis: Redis,
  userId: string,
  familyId: string,
  credentialVersion = 0,
): Promise<boolean> {
  const revoked = await redis.eval(`
    local rawSession = redis.call('GET', KEYS[2])
    if not rawSession then return 0 end
    local session = cjson.decode(rawSession)
    local version = session.credential_version or 0
    if session.user_id ~= ARGV[1] or type(version) ~= 'number' or version ~= tonumber(ARGV[3]) then return 0 end
    for _, member in ipairs(redis.call('SMEMBERS', KEYS[1])) do
      redis.call('DEL', 'auth:refresh:' .. member)
    end
    redis.call('DEL', KEYS[1], KEYS[2])
    redis.call('SREM', KEYS[3], ARGV[2])
    return 1
  `, 3, familyKey(familyId), sessionKey(familyId), userFamKey(userId), userId, familyId, credentialVersion);
  return Number(revoked) === 1;
}

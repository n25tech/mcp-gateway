import type {
  McpTool,
  PublicUpstreamServer,
  RequestLogEntry,
  UpstreamAuthType,
  UpstreamStatus,
} from "../../shared/types";
import type { D1DatabaseLike } from "../types";
import { decryptJson, encryptJson } from "./crypto";
import { DEFAULT_UPSTREAM_SERVERS } from "./defaults";

export interface UpstreamCredentials {
  bearerToken?: string;
  headers?: Record<string, string>;
  oauthAccessToken?: string;
  oauthRefreshToken?: string;
  oauthClientSecret?: string;
}

export interface UpstreamOAuthMeta {
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  registrationEndpoint?: string;
  clientId?: string;
  authMethod?: string;
  scope?: string;
  tokenExpiresAt?: number | null;
  connectedAt?: number | null;
  hasRefreshToken?: boolean;
}

export interface UpstreamCapabilities {
  tools?: boolean;
  prompts?: boolean;
  resources?: boolean;
  requiresSession?: boolean;
}

export interface UpstreamServerRow {
  id: string;
  user_id: string;
  slug: string;
  name: string;
  description: string;
  url: string;
  enabled: number;
  is_default: number;
  auth_type: UpstreamAuthType;
  credentials_enc: string | null;
  oauth_meta_json: string | null;
  disabled_tools_json: string;
  cached_tools_json: string;
  cached_instructions: string;
  cached_capabilities_json: string;
  last_synced_at: number | null;
  last_status: UpstreamStatus;
  last_error: string | null;
  created_at: number;
  updated_at: number;
}

export interface UpstreamServerRecord {
  id: string;
  userId: string;
  slug: string;
  name: string;
  description: string;
  url: string;
  enabled: boolean;
  isDefault: boolean;
  authType: UpstreamAuthType;
  credentialsEnc: string | null;
  oauthMeta: UpstreamOAuthMeta;
  disabledTools: string[];
  cachedTools: McpTool[];
  cachedInstructions: string;
  cachedCapabilities: UpstreamCapabilities;
  lastSyncedAt: number | null;
  lastStatus: UpstreamStatus;
  lastError: string | null;
  createdAt: number;
  updatedAt: number;
}

const SLUG_REGEX = /^[a-z0-9][a-z0-9_-]{0,19}$/;
const RESERVED_SLUGS = new Set(["gateway", "mcpgw", "system"]);
const MAX_SERVERS_PER_USER = 30;
const MAX_LOGS_PER_USER = 100;

export function normalizeSlug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 20);
}

export function validateSlug(slug: string): string | null {
  if (!SLUG_REGEX.test(slug)) {
    return "Slug must be 1-20 lowercase letters, numbers, hyphens, or underscores.";
  }
  if (RESERVED_SLUGS.has(slug)) {
    return `Slug "${slug}" is reserved.`;
  }
  return null;
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function rowToRecord(row: UpstreamServerRow): UpstreamServerRecord {
  return {
    id: row.id,
    userId: row.user_id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    url: row.url,
    enabled: Boolean(row.enabled),
    isDefault: Boolean(row.is_default),
    authType: row.auth_type,
    credentialsEnc: row.credentials_enc,
    oauthMeta: safeJsonParse<UpstreamOAuthMeta>(row.oauth_meta_json, {}),
    disabledTools: safeJsonParse<string[]>(row.disabled_tools_json, []),
    cachedTools: safeJsonParse<McpTool[]>(row.cached_tools_json, []),
    cachedInstructions: row.cached_instructions || "",
    cachedCapabilities: safeJsonParse<UpstreamCapabilities>(
      row.cached_capabilities_json,
      {},
    ),
    lastSyncedAt: row.last_synced_at,
    lastStatus: row.last_status,
    lastError: row.last_error,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function decryptServerCredentials(
  record: UpstreamServerRecord,
  encryptionKey: string | undefined,
): Promise<UpstreamCredentials> {
  if (!record.credentialsEnc || !encryptionKey) return {};
  try {
    return await decryptJson<UpstreamCredentials>(
      record.credentialsEnc,
      encryptionKey,
    );
  } catch {
    return {};
  }
}

export async function toPublicServer(
  record: UpstreamServerRecord,
  encryptionKey: string | undefined,
): Promise<PublicUpstreamServer> {
  const creds = await decryptServerCredentials(record, encryptionKey);
  let hasCredentials = false;
  let credentialHint: string | null = null;
  let oauthConnected = false;

  if (record.authType === "bearer" && creds.bearerToken) {
    hasCredentials = true;
    const tail = creds.bearerToken.slice(-4);
    credentialHint = `Bearer ••••${tail}`;
  } else if (
    record.authType === "headers" &&
    creds.headers &&
    Object.keys(creds.headers).length > 0
  ) {
    hasCredentials = true;
    const keys = Object.keys(creds.headers);
    credentialHint = `${keys.length} header${keys.length === 1 ? "" : "s"} (${keys.slice(0, 2).join(", ")}${keys.length > 2 ? "…" : ""})`;
  } else if (record.authType === "oauth" && creds.oauthAccessToken) {
    hasCredentials = true;
    oauthConnected = true;
    credentialHint = "OAuth connected";
  }

  return {
    id: record.id,
    slug: record.slug,
    name: record.name,
    description: record.description,
    url: record.url,
    enabled: record.enabled,
    isDefault: record.isDefault,
    authType: record.authType,
    hasCredentials,
    credentialHint,
    oauthConnected,
    oauthExpiresAt: record.oauthMeta.tokenExpiresAt ?? null,
    oauthHasRefresh: Boolean(creds.oauthRefreshToken || record.oauthMeta.hasRefreshToken),
    oauthClientId: record.oauthMeta.clientId ?? null,
    disabledTools: record.disabledTools,
    tools: record.cachedTools,
    instructions: record.cachedInstructions,
    lastSyncedAt: record.lastSyncedAt,
    lastStatus: record.lastStatus,
    lastError: record.lastError,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

/**
 * Ensures the user profile row exists and seeds default MCP servers (Minuet and Tonik)
 * the first time a user accesses the gateway (either via Web UI or direct MCP JWT).
 */
export async function ensureDefaultServersSeeded(
  db: D1DatabaseLike,
  userId: string,
): Promise<void> {
  await db
    .prepare(
      `INSERT OR IGNORE INTO user_profiles (user_id, defaults_seeded, created_at)
       VALUES (?, 0, ?)`,
    )
    .bind(userId, Date.now())
    .run();

  const userRow = await db
    .prepare("SELECT defaults_seeded FROM user_profiles WHERE user_id = ?")
    .bind(userId)
    .first<{ defaults_seeded: number }>();

  if (!userRow || userRow.defaults_seeded) return;

  await insertMissingDefaults(db, userId);
  await db
    .prepare("UPDATE user_profiles SET defaults_seeded = 1 WHERE user_id = ?")
    .bind(userId)
    .run();
}

export async function insertMissingDefaults(
  db: D1DatabaseLike,
  userId: string,
): Promise<number> {
  const now = Date.now();
  let added = 0;
  for (const seed of DEFAULT_UPSTREAM_SERVERS) {
    const res = await db
      .prepare(
        `INSERT OR IGNORE INTO upstream_servers (
          id, user_id, slug, name, description, url, enabled, is_default,
          auth_type, last_status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 'needs_auth', ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        userId,
        seed.slug,
        seed.name,
        seed.description,
        seed.url,
        seed.enabled ? 1 : 0,
        seed.authType,
        now,
        now,
      )
      .run();
    added += res.meta?.changes ?? 0;
  }
  return added;
}

export async function listUpstreamServers(
  db: D1DatabaseLike,
  userId: string,
): Promise<UpstreamServerRecord[]> {
  await ensureDefaultServersSeeded(db, userId);
  const { results } = await db
    .prepare(
      `SELECT * FROM upstream_servers
       WHERE user_id = ?
       ORDER BY is_default DESC, created_at ASC`,
    )
    .bind(userId)
    .all<UpstreamServerRow>();
  return results.map(rowToRecord);
}

export async function getUpstreamServerById(
  db: D1DatabaseLike,
  userId: string,
  id: string,
): Promise<UpstreamServerRecord | null> {
  const row = await db
    .prepare("SELECT * FROM upstream_servers WHERE user_id = ? AND id = ?")
    .bind(userId, id)
    .first<UpstreamServerRow>();
  return row ? rowToRecord(row) : null;
}

export async function getUpstreamServerBySlug(
  db: D1DatabaseLike,
  userId: string,
  slug: string,
): Promise<UpstreamServerRecord | null> {
  const row = await db
    .prepare("SELECT * FROM upstream_servers WHERE user_id = ? AND slug = ?")
    .bind(userId, slug)
    .first<UpstreamServerRow>();
  return row ? rowToRecord(row) : null;
}

export interface CreateServerInput {
  slug: string;
  name: string;
  description: string;
  url: string;
  enabled: boolean;
  authType: UpstreamAuthType;
  credentials?: UpstreamCredentials;
  oauthClientId?: string;
}

export async function createUpstreamServer(
  db: D1DatabaseLike,
  userId: string,
  input: CreateServerInput,
  encryptionKey: string | undefined,
): Promise<UpstreamServerRecord> {
  const countRow = await db
    .prepare("SELECT COUNT(*) as cnt FROM upstream_servers WHERE user_id = ?")
    .bind(userId)
    .first<{ cnt: number }>();
  if ((countRow?.cnt ?? 0) >= MAX_SERVERS_PER_USER) {
    throw new RangeError(
      `You can configure at most ${MAX_SERVERS_PER_USER} MCP servers.`,
    );
  }

  const existingSlug = await getUpstreamServerBySlug(db, userId, input.slug);
  if (existingSlug) {
    throw new Error(`A server with slug "${input.slug}" already exists.`);
  }

  const hasCreds =
    input.credentials && Object.keys(input.credentials).length > 0;
  const credentialsEnc = hasCreds
    ? await encryptJson(input.credentials, encryptionKey || "")
    : null;
  const oauthMeta: UpstreamOAuthMeta = input.oauthClientId
    ? { clientId: input.oauthClientId }
    : {};
  const initialStatus: UpstreamStatus =
    input.authType === "oauth" && !input.credentials?.oauthAccessToken
      ? "needs_auth"
      : "untested";

  const now = Date.now();
  const id = crypto.randomUUID();
  await db
    .prepare(
      `INSERT INTO upstream_servers (
        id, user_id, slug, name, description, url, enabled, is_default,
        auth_type, credentials_enc, oauth_meta_json, last_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      userId,
      input.slug,
      input.name,
      input.description,
      input.url,
      input.enabled ? 1 : 0,
      input.authType,
      credentialsEnc,
      JSON.stringify(oauthMeta),
      initialStatus,
      now,
      now,
    )
    .run();

  const created = await getUpstreamServerById(db, userId, id);
  if (!created) throw new Error("Failed to load created server.");
  return created;
}

export interface UpdateServerInput {
  slug?: string;
  name?: string;
  description?: string;
  url?: string;
  enabled?: boolean;
  authType?: UpstreamAuthType;
  credentials?: UpstreamCredentials | null;
  clearCredentials?: boolean;
  oauthClientId?: string | null;
  disabledTools?: string[];
}

export async function updateUpstreamServer(
  db: D1DatabaseLike,
  userId: string,
  id: string,
  patch: UpdateServerInput,
  encryptionKey: string | undefined,
): Promise<UpstreamServerRecord | null> {
  const existing = await getUpstreamServerById(db, userId, id);
  if (!existing) return null;

  const nextSlug = patch.slug ?? existing.slug;
  if (nextSlug !== existing.slug) {
    const conflict = await getUpstreamServerBySlug(db, userId, nextSlug);
    if (conflict && conflict.id !== id) {
      throw new Error(`A server with slug "${nextSlug}" already exists.`);
    }
  }

  const nextAuthType = patch.authType ?? existing.authType;
  let nextCredsEnc = existing.credentialsEnc;
  let nextOAuthMeta: UpstreamOAuthMeta = { ...existing.oauthMeta };
  let nextStatus = existing.lastStatus;

  if (patch.clearCredentials) {
    nextCredsEnc = null;
    nextOAuthMeta = patch.oauthClientId ? { clientId: patch.oauthClientId } : {};
    nextStatus = nextAuthType === "oauth" ? "needs_auth" : "untested";
  } else if (patch.credentials !== undefined && patch.credentials !== null) {
    const currentCreds = await decryptServerCredentials(existing, encryptionKey);
    const merged: UpstreamCredentials = { ...currentCreds, ...patch.credentials };
    nextCredsEnc = await encryptJson(merged, encryptionKey || "");
    if (nextStatus === "needs_auth" && (merged.bearerToken || merged.headers || merged.oauthAccessToken)) {
      nextStatus = "untested";
    }
  }

  if (patch.oauthClientId !== undefined) {
    nextOAuthMeta.clientId = patch.oauthClientId || undefined;
  }

  const urlChanged = patch.url !== undefined && patch.url !== existing.url;
  if (urlChanged) {
    nextStatus = nextAuthType === "oauth" ? "needs_auth" : "untested";
  }

  const now = Date.now();
  await db
    .prepare(
      `UPDATE upstream_servers SET
        slug = ?, name = ?, description = ?, url = ?, enabled = ?,
        auth_type = ?, credentials_enc = ?, oauth_meta_json = ?,
        disabled_tools_json = ?, last_status = ?, updated_at = ?
       WHERE id = ? AND user_id = ?`,
    )
    .bind(
      nextSlug,
      patch.name ?? existing.name,
      patch.description ?? existing.description,
      patch.url ?? existing.url,
      (patch.enabled ?? existing.enabled) ? 1 : 0,
      nextAuthType,
      nextCredsEnc,
      JSON.stringify(nextOAuthMeta),
      JSON.stringify(patch.disabledTools ?? existing.disabledTools),
      nextStatus,
      now,
      id,
      userId,
    )
    .run();

  return getUpstreamServerById(db, userId, id);
}

export async function saveUpstreamOAuthTokens(
  db: D1DatabaseLike,
  userId: string,
  serverId: string,
  {
    credentials,
    oauthMeta,
    encryptionKey,
  }: {
    credentials: UpstreamCredentials;
    oauthMeta: UpstreamOAuthMeta;
    encryptionKey: string | undefined;
  },
): Promise<void> {
  const credentialsEnc = await encryptJson(credentials, encryptionKey || "");
  await db
    .prepare(
      `UPDATE upstream_servers SET
        auth_type = 'oauth', credentials_enc = ?, oauth_meta_json = ?,
        last_error = NULL, updated_at = ?
       WHERE id = ? AND user_id = ?`,
    )
    .bind(
      credentialsEnc,
      JSON.stringify(oauthMeta),
      Date.now(),
      serverId,
      userId,
    )
    .run();
}

export async function saveUpstreamSyncResult(
  db: D1DatabaseLike,
  userId: string,
  serverId: string,
  result: {
    status: UpstreamStatus;
    error: string | null;
    tools?: McpTool[];
    instructions?: string;
    capabilities?: UpstreamCapabilities;
  },
): Promise<void> {
  const now = Date.now();
  if (result.tools !== undefined) {
    await db
      .prepare(
        `UPDATE upstream_servers SET
          cached_tools_json = ?, cached_instructions = ?, cached_capabilities_json = ?,
          last_synced_at = ?, last_status = ?, last_error = ?, updated_at = ?
         WHERE id = ? AND user_id = ?`,
      )
      .bind(
        JSON.stringify(result.tools),
        result.instructions ?? "",
        JSON.stringify(result.capabilities ?? {}),
        now,
        result.status,
        result.error,
        now,
        serverId,
        userId,
      )
      .run();
  } else {
    await db
      .prepare(
        `UPDATE upstream_servers SET
          last_synced_at = ?, last_status = ?, last_error = ?, updated_at = ?
         WHERE id = ? AND user_id = ?`,
      )
      .bind(now, result.status, result.error, now, serverId, userId)
      .run();
  }
}

export async function deleteUpstreamServer(
  db: D1DatabaseLike,
  userId: string,
  id: string,
): Promise<boolean> {
  const res = await db
    .prepare("DELETE FROM upstream_servers WHERE id = ? AND user_id = ?")
    .bind(id, userId)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

export async function recordRequestLog(
  db: D1DatabaseLike,
  entry: {
    userId: string;
    serverSlug: string;
    toolName: string;
    actor: string;
    status: "ok" | "error";
    durationMs: number;
    errorMessage?: string | null;
  },
): Promise<void> {
  const now = Date.now();
  await db
    .prepare(
      `INSERT INTO request_logs (id, user_id, server_slug, tool_name, actor, status, duration_ms, error_message, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      crypto.randomUUID(),
      entry.userId,
      entry.serverSlug,
      entry.toolName,
      entry.actor.slice(0, 60),
      entry.status,
      Math.max(0, Math.round(entry.durationMs)),
      entry.errorMessage ? entry.errorMessage.slice(0, 300) : null,
      now,
    )
    .run();

  // Keep only the latest MAX_LOGS_PER_USER entries per user
  await db
    .prepare(
      `DELETE FROM request_logs WHERE user_id = ? AND id NOT IN (
         SELECT id FROM request_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?
       )`,
    )
    .bind(entry.userId, entry.userId, MAX_LOGS_PER_USER)
    .run();
}

export async function listRequestLogs(
  db: D1DatabaseLike,
  userId: string,
  limit = 50,
): Promise<RequestLogEntry[]> {
  const { results } = await db
    .prepare(
      `SELECT id, server_slug, tool_name, actor, status, duration_ms, error_message, created_at
       FROM request_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?`,
    )
    .bind(userId, limit)
    .all<{
      id: string;
      server_slug: string;
      tool_name: string;
      actor: string;
      status: "ok" | "error";
      duration_ms: number;
      error_message: string | null;
      created_at: number;
    }>();

  return results.map((r) => ({
    id: r.id,
    serverSlug: r.server_slug,
    toolName: r.tool_name,
    actor: r.actor,
    status: r.status,
    durationMs: r.duration_ms,
    errorMessage: r.error_message,
    createdAt: r.created_at,
  }));
}

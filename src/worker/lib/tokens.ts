import type { PublicToken, TokenScope } from "../../shared/types";
import type { D1DatabaseLike } from "../types";
import { randomSecret, sha256Hex } from "./crypto";

export type { PublicToken, TokenScope };
export const SCOPES: readonly TokenScope[] = ["read", "write"] as const;
export const TOKEN_PREFIX = "mgw_";
const MAX_TOKENS_PER_USER = 20;
const DAY_MS = 24 * 60 * 60 * 1000;

interface TokenDbRow {
  id: string;
  user_id?: string;
  name: string;
  scopes: string;
  created_at: number;
  expires_at: number | null;
  last_used_at: number | null;
}

export interface CreatedToken extends PublicToken {
  token: string;
}

export interface AuthenticatedToken {
  userId: string;
  tokenId: string;
  name: string;
  scopes: TokenScope[];
}

function parseScopes(raw: string): TokenScope[] {
  return raw
    .split(",")
    .filter((s): s is TokenScope => s === "read" || s === "write");
}

function toPublicToken(row: TokenDbRow): PublicToken {
  return {
    id: row.id,
    name: row.name,
    scopes: parseScopes(row.scopes),
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    lastUsedAt: row.last_used_at,
  };
}

export async function listTokens(
  db: D1DatabaseLike,
  userId: string,
): Promise<PublicToken[]> {
  const { results } = await db
    .prepare(
      `SELECT id, name, scopes, created_at, expires_at, last_used_at FROM api_tokens
       WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC`,
    )
    .bind(userId)
    .all<TokenDbRow>();
  return results.map(toPublicToken);
}

export async function createToken(
  db: D1DatabaseLike,
  userId: string,
  {
    name,
    scopes,
    expiresInDays,
  }: { name: string; scopes: TokenScope[]; expiresInDays: number },
): Promise<CreatedToken> {
  const existing = await db
    .prepare(
      "SELECT COUNT(*) AS count FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL",
    )
    .bind(userId)
    .first<{ count: number }>();
  if ((existing?.count ?? 0) >= MAX_TOKENS_PER_USER) {
    throw new RangeError(
      `You can have at most ${MAX_TOKENS_PER_USER} tokens. Revoke one first.`,
    );
  }
  const token = randomSecret(TOKEN_PREFIX, 32);
  const now = Date.now();
  const row: TokenDbRow = {
    id: crypto.randomUUID(),
    name,
    scopes: scopes.join(","),
    created_at: now,
    expires_at: expiresInDays ? now + expiresInDays * DAY_MS : null,
    last_used_at: null,
  };
  await db
    .prepare(
      `INSERT INTO api_tokens (id, user_id, name, token_hash, scopes, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      row.id,
      userId,
      row.name,
      await sha256Hex(token),
      row.scopes,
      row.created_at,
      row.expires_at,
    )
    .run();
  return { token, ...toPublicToken(row) };
}

export async function revokeToken(
  db: D1DatabaseLike,
  userId: string,
  id: string,
): Promise<boolean> {
  const result = await db
    .prepare(
      "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(Date.now(), id, userId)
    .run();
  return (result.meta?.changes ?? 0) === 1;
}

/**
 * Authenticates "Authorization: Bearer mgw_..." or "?token=mgw_...".
 */
export async function authenticateToken(
  db: D1DatabaseLike,
  request: Request,
): Promise<AuthenticatedToken | null> {
  const header = request.headers.get("Authorization") || "";
  const bearer = header.match(/^Bearer\s+(\S+)$/i);
  const token = bearer
    ? bearer[1]
    : new URL(request.url).searchParams.get("token");
  if (!token || !token.startsWith(TOKEN_PREFIX)) return null;

  const row = await db
    .prepare(
      `SELECT id, user_id, name, scopes, expires_at, last_used_at FROM api_tokens
       WHERE token_hash = ? AND revoked_at IS NULL`,
    )
    .bind(await sha256Hex(token))
    .first<TokenDbRow & { user_id: string }>();
  const now = Date.now();
  if (!row || (row.expires_at && row.expires_at <= now)) return null;

  if (!row.last_used_at || now - row.last_used_at > 60 * 1000) {
    await db
      .prepare("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
      .bind(now, row.id)
      .run();
  }
  return {
    userId: row.user_id,
    tokenId: row.id,
    name: row.name,
    scopes: parseScopes(row.scopes),
  };
}

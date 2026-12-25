import type { Context } from "hono";
import { bytesToBase64Url, sha256Base64Url, timingSafeEqual } from "./lib/crypto";
import type { AuthUser, Env } from "./types";

export const SESSION_COOKIE_NAME = "mcpgw_session";
export const OAUTH_STATE_COOKIE_NAME = "mcpgw_oauth_state";
const SESSION_TTL_DAYS = 30;

export { timingSafeEqual };

export function generateRandomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function parseCookieHeader(
  header: string | undefined,
): Record<string, string> {
  if (!header) return {};
  const map: Record<string, string> = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        map[key] = decodeURIComponent(val);
      } catch {
        map[key] = val;
      }
    }
  }
  return map;
}

export function formatCookie(
  name: string,
  value: string,
  options: {
    maxAgeSec: number;
    secure: boolean;
    httpOnly?: boolean;
    sameSite?: "Lax" | "Strict";
    path?: string;
  },
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${options.path ?? "/"}`,
    `Max-Age=${options.maxAgeSec}`,
    `SameSite=${options.sameSite ?? "Lax"}`,
  ];
  if (options.httpOnly !== false) parts.push("HttpOnly");
  if (options.secure) parts.push("Secure");
  return parts.join("; ");
}

export function isAuthConfigured(env: Env): boolean {
  return Boolean(env.DB && env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
}

export function isHttpsRequest(req: Request): boolean {
  return new URL(req.url).protocol === "https:";
}

export function isLocalhostOrigin(url: string): boolean {
  try {
    const host = new URL(url).hostname;
    return host === "localhost" || host === "127.0.0.1";
  } catch {
    return false;
  }
}

export function verifySameOrigin(req: Request): boolean {
  const reqOrigin = new URL(req.url).origin;
  const origin = req.headers.get("Origin");
  if (origin) return origin === reqOrigin;
  const secFetchSite = req.headers.get("Sec-Fetch-Site");
  if (secFetchSite) {
    return secFetchSite === "same-origin" || secFetchSite === "none";
  }
  return true;
}

export async function createSessionForUser(
  env: Env,
  user: AuthUser,
): Promise<{ token: string; expiresAt: string }> {
  if (!env.DB) throw new Error("D1 database binding missing");
  const now = new Date();
  const expires = new Date(now.getTime() + SESSION_TTL_DAYS * 86400 * 1000);
  const token = generateRandomToken(32);
  const tokenHash = await sha256Base64Url(token);

  await env.DB.prepare(
    `INSERT INTO users (id, email, name, avatar_url, created_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       email = excluded.email,
       name = excluded.name,
       avatar_url = excluded.avatar_url`,
  )
    .bind(
      user.id,
      user.email.toLowerCase(),
      user.name,
      user.avatarUrl ?? null,
      now.toISOString(),
    )
    .run();

  await env.DB.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at, created_at)
     VALUES (?, ?, ?, ?)`,
  )
    .bind(tokenHash, user.id, expires.toISOString(), now.toISOString())
    .run();

  return { token, expiresAt: expires.toISOString() };
}

export async function getAuthenticatedUser(
  c: Context<{ Bindings: Env }>,
): Promise<AuthUser | null> {
  const db = c.env?.DB;
  if (!db) return null;
  const cookies = parseCookieHeader(c.req.header("Cookie"));
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) return null;

  const tokenHash = await sha256Base64Url(token);
  const row = await db
    .prepare(
      `SELECT u.id, u.email, u.name, u.avatar_url, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`,
    )
    .bind(tokenHash)
    .first<{
      id: string;
      email: string;
      name: string;
      avatar_url: string | null;
      expires_at: string;
    }>();

  if (!row) return null;
  if (Date.parse(row.expires_at) <= Date.now()) {
    await db
      .prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(tokenHash)
      .run();
    return null;
  }

  return {
    id: row.id,
    email: row.email,
    name: row.name,
    avatarUrl: row.avatar_url ?? undefined,
  };
}

export async function revokeSession(
  c: Context<{ Bindings: Env }>,
): Promise<void> {
  const db = c.env?.DB;
  if (!db) return;
  const cookies = parseCookieHeader(c.req.header("Cookie"));
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) return;
  const tokenHash = await sha256Base64Url(token);
  await db
    .prepare("DELETE FROM sessions WHERE token_hash = ?")
    .bind(tokenHash)
    .run();
}

import type { D1DatabaseLike } from "../types";
import { randomSecret, sha256Base64Url, sha256Hex, timingSafeEqual } from "./crypto";
import { createToken, revokeToken, type TokenScope } from "./tokens";

export const OAUTH_CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, Accept, MCP-Protocol-Version, Mcp-Session-Id",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
};

export type AccessLevelKey = "read" | "write";

export const ACCESS_LEVELS: Record<
  AccessLevelKey,
  { scopes: TokenScope[]; label: string; detail: string }
> = {
  read: {
    scopes: ["read"],
    label: "Read-only tools",
    detail:
      "Only expose tools marked read-only across your enabled upstream MCP servers.",
  },
  write: {
    scopes: ["read", "write"],
    label: "All tools (read & write)",
    detail:
      "Expose all enabled tools across your connected MCP servers, including create, edit, and delete actions.",
  },
};

const AUTH_METHODS = ["none", "client_secret_post", "client_secret_basic"] as const;
type AuthMethod = (typeof AUTH_METHODS)[number];
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TOKEN_DAYS = 90;
const ACCESS_TOKEN_TTL_SECONDS = ACCESS_TOKEN_DAYS * 24 * 60 * 60;
const REFRESH_TOKEN_TTL_MS = 180 * 24 * 60 * 60 * 1000;
const PKCE_VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;
const PKCE_CHALLENGE = /^[A-Za-z0-9\-_]{43,128}$/;

export class OAuthError extends Error {
  error: string;
  description: string;
  status: number;

  constructor(error: string, description: string, status = 400) {
    super(description);
    this.error = error;
    this.description = description;
    this.status = status;
  }
}

export interface OAuthClient {
  clientId: string;
  clientSecretHash: string | null;
  clientName: string;
  redirectUris: string[];
  authMethod: AuthMethod;
}

export function protectedResourceMetadata(origin: string) {
  return {
    resource: `${origin}/api/mcp`,
    authorization_servers: [origin],
    scopes_supported: ["read", "write"],
    bearer_methods_supported: ["header"],
  };
}

export function authorizationServerMetadata(origin: string) {
  return {
    issuer: origin,
    authorization_endpoint: `${origin}/api/oauth/authorize`,
    token_endpoint: `${origin}/api/oauth/token`,
    registration_endpoint: `${origin}/api/oauth/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: [...AUTH_METHODS],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: ["read", "write"],
    op_policy_uri: `${origin}/privacy`,
    op_tos_uri: `${origin}/terms`,
  };
}

export function isValidRedirectUri(uri: unknown): uri is string {
  if (typeof uri !== "string" || !uri || uri.length > 500) return false;
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.hash) return false;
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return true;
  }
  return false;
}

export function isValidResource(
  resource: string | undefined | null,
  origin: string,
): boolean {
  if (!resource) return true;
  const normalized = String(resource).replace(/\/+$/, "");
  return normalized === `${origin}/api/mcp` || normalized === origin;
}

export function isValidCodeChallenge(challenge: unknown): challenge is string {
  return typeof challenge === "string" && PKCE_CHALLENGE.test(challenge);
}

export function defaultLevelForScope(scopeString?: string): AccessLevelKey {
  const requested = new Set(String(scopeString || "").split(/\s+/).filter(Boolean));
  if (requested.has("write")) return "write";
  if (requested.has("read") && requested.size === 1) return "read";
  return "write";
}

export function scopesForLevel(level?: string): TokenScope[] {
  if (level === "read") return ACCESS_LEVELS.read.scopes;
  return ACCESS_LEVELS.write.scopes;
}

export async function registerClient(
  db: D1DatabaseLike,
  body: unknown,
  now = Date.now(),
) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new OAuthError(
      "invalid_client_metadata",
      "Registration body must be a JSON object.",
    );
  }
  const obj = body as Record<string, unknown>;
  const redirectUris = obj.redirect_uris;
  if (
    !Array.isArray(redirectUris) ||
    !redirectUris.length ||
    redirectUris.length > 20 ||
    !redirectUris.every(isValidRedirectUri)
  ) {
    throw new OAuthError(
      "invalid_redirect_uri",
      "redirect_uris must be a non-empty list of valid https (or localhost) URIs.",
    );
  }
  const authMethod = (obj.token_endpoint_auth_method ?? "none") as AuthMethod;
  if (!AUTH_METHODS.includes(authMethod)) {
    throw new OAuthError(
      "invalid_client_metadata",
      `token_endpoint_auth_method must be one of: ${AUTH_METHODS.join(", ")}.`,
    );
  }
  const rawName = typeof obj.client_name === "string" ? obj.client_name.trim() : "";
  const fallbackHost = new URL(redirectUris[0]).hostname;
  const clientName = (rawName || fallbackHost || "AI Assistant").slice(0, 60);
  const clientId = randomSecret("mgwc_", 18);
  const clientSecret = authMethod === "none" ? null : randomSecret("mgws_", 32);
  const secretHash = clientSecret ? await sha256Hex(clientSecret) : null;

  await db
    .prepare(
      `INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, redirect_uris, auth_method, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      clientId,
      secretHash,
      clientName,
      JSON.stringify(redirectUris),
      authMethod,
      now,
    )
    .run();

  return {
    client_id: clientId,
    ...(clientSecret
      ? { client_secret: clientSecret, client_secret_expires_at: 0 }
      : {}),
    client_id_issued_at: Math.floor(now / 1000),
    client_name: clientName,
    redirect_uris: redirectUris,
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: authMethod,
  };
}

export async function getClient(
  db: D1DatabaseLike,
  clientId: unknown,
): Promise<OAuthClient | null> {
  if (typeof clientId !== "string" || !clientId) return null;
  const row = await db
    .prepare(
      "SELECT client_id, client_secret_hash, client_name, redirect_uris, auth_method FROM oauth_clients WHERE client_id = ?",
    )
    .bind(clientId)
    .first<{
      client_id: string;
      client_secret_hash: string | null;
      client_name: string;
      redirect_uris: string;
      auth_method: AuthMethod;
    }>();
  if (!row) return null;
  return {
    clientId: row.client_id,
    clientSecretHash: row.client_secret_hash,
    clientName: row.client_name,
    redirectUris: JSON.parse(row.redirect_uris) as string[],
    authMethod: row.auth_method,
  };
}

export async function authenticateOAuthClient(
  db: D1DatabaseLike,
  request: Request,
  params: Record<string, string>,
): Promise<OAuthClient> {
  let clientId = params.client_id || "";
  let clientSecret = params.client_secret || "";
  const authHeader = request.headers.get("Authorization") || "";
  const basic = authHeader.match(/^Basic\s+(\S+)$/i);
  if (basic) {
    let decoded: string;
    try {
      decoded = atob(basic[1]);
    } catch {
      throw new OAuthError(
        "invalid_client",
        "Malformed Basic authorization header.",
        401,
      );
    }
    const sep = decoded.indexOf(":");
    if (sep === -1) {
      throw new OAuthError(
        "invalid_client",
        "Malformed Basic authorization header.",
        401,
      );
    }
    const headerId = decodeURIComponent(decoded.slice(0, sep).replace(/\+/g, " "));
    const headerSecret = decodeURIComponent(
      decoded.slice(sep + 1).replace(/\+/g, " "),
    );
    if (clientId && clientId !== headerId) {
      throw new OAuthError("invalid_client", "Client ID mismatch.", 401);
    }
    clientId = headerId;
    clientSecret = headerSecret;
  }
  const client = await getClient(db, clientId);
  if (!client) throw new OAuthError("invalid_client", "Unknown client_id.", 401);
  if (client.clientSecretHash) {
    if (
      !clientSecret ||
      !timingSafeEqual(await sha256Hex(clientSecret), client.clientSecretHash)
    ) {
      throw new OAuthError("invalid_client", "Invalid client_secret.", 401);
    }
  }
  return client;
}

export async function createAuthorizationCode(
  db: D1DatabaseLike,
  {
    clientId,
    userId,
    redirectUri,
    codeChallenge,
    scopes,
    clientName,
    resource,
  }: {
    clientId: string;
    userId: string;
    redirectUri: string;
    codeChallenge: string;
    scopes: TokenScope[];
    clientName: string;
    resource?: string | null;
  },
  now = Date.now(),
): Promise<string> {
  const code = randomSecret("mgwa_", 32);
  await db.prepare("DELETE FROM oauth_codes WHERE expires_at <= ?").bind(now).run();
  await db
    .prepare(
      `INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scopes, client_name, resource, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      await sha256Hex(code),
      clientId,
      userId,
      redirectUri,
      codeChallenge,
      scopes.join(","),
      clientName,
      resource || null,
      now + CODE_TTL_MS,
    )
    .run();
  return code;
}

async function issueTokenPair(
  db: D1DatabaseLike,
  {
    userId,
    clientId,
    clientName,
    scopes,
  }: {
    userId: string;
    clientId: string;
    clientName: string;
    scopes: TokenScope[];
  },
  now = Date.now(),
) {
  let created;
  try {
    created = await createToken(db, userId, {
      name: clientName.slice(0, 60),
      scopes,
      expiresInDays: ACCESS_TOKEN_DAYS,
    });
  } catch (error) {
    throw new OAuthError(
      "server_error",
      error instanceof Error ? error.message : "Could not issue access token.",
      500,
    );
  }
  const refreshToken = randomSecret("mgwr_", 32);
  await db
    .prepare(
      `INSERT INTO oauth_refresh_tokens (token_hash, api_token_id, client_id, user_id, scopes, client_name, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      await sha256Hex(refreshToken),
      created.id,
      clientId,
      userId,
      scopes.join(","),
      clientName,
      now + REFRESH_TOKEN_TTL_MS,
    )
    .run();
  return {
    access_token: created.token,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    refresh_token: refreshToken,
    scope: scopes.join(" "),
  };
}

function parseScopes(raw: string): TokenScope[] {
  return raw
    .split(",")
    .filter((s): s is TokenScope => s === "read" || s === "write");
}

export async function exchangeAuthorizationCode(
  db: D1DatabaseLike,
  {
    client,
    code,
    redirectUri,
    codeVerifier,
    resource,
  }: {
    client: OAuthClient;
    code?: string;
    redirectUri?: string;
    codeVerifier?: string;
    resource?: string;
  },
  now = Date.now(),
) {
  if (!code || !redirectUri || !codeVerifier) {
    throw new OAuthError(
      "invalid_request",
      "code, redirect_uri, and code_verifier are required.",
    );
  }
  if (!PKCE_VERIFIER.test(codeVerifier)) {
    throw new OAuthError("invalid_grant", "Invalid code_verifier.");
  }
  const codeHash = await sha256Hex(code);
  const row = await db
    .prepare(
      `SELECT client_id, user_id, redirect_uri, code_challenge, scopes, client_name, resource, expires_at
       FROM oauth_codes WHERE code_hash = ?`,
    )
    .bind(codeHash)
    .first<{
      client_id: string;
      user_id: string;
      redirect_uri: string;
      code_challenge: string;
      scopes: string;
      client_name: string;
      resource: string | null;
      expires_at: number;
    }>();
  if (!row) {
    throw new OAuthError(
      "invalid_grant",
      "Authorization code is invalid or has already been used.",
    );
  }
  const consumed = await db
    .prepare("DELETE FROM oauth_codes WHERE code_hash = ?")
    .bind(codeHash)
    .run();
  if ((consumed.meta?.changes ?? 0) !== 1) {
    throw new OAuthError("invalid_grant", "Authorization code has already been used.");
  }
  if (row.expires_at <= now) {
    throw new OAuthError("invalid_grant", "Authorization code has expired.");
  }
  if (row.client_id !== client.clientId || row.redirect_uri !== redirectUri) {
    throw new OAuthError(
      "invalid_grant",
      "Authorization code does not match client or redirect_uri.",
    );
  }
  if (
    row.resource &&
    resource &&
    String(row.resource).replace(/\/+$/, "") !==
      String(resource).replace(/\/+$/, "")
  ) {
    throw new OAuthError("invalid_grant", "Resource mismatch.");
  }
  if (!timingSafeEqual(await sha256Base64Url(codeVerifier), row.code_challenge)) {
    throw new OAuthError("invalid_grant", "PKCE code_verifier verification failed.");
  }
  return issueTokenPair(
    db,
    {
      userId: row.user_id,
      clientId: row.client_id,
      clientName: row.client_name,
      scopes: parseScopes(row.scopes),
    },
    now,
  );
}

export async function exchangeRefreshToken(
  db: D1DatabaseLike,
  { client, refreshToken }: { client: OAuthClient; refreshToken?: string },
  now = Date.now(),
) {
  if (!refreshToken) {
    throw new OAuthError("invalid_request", "refresh_token is required.");
  }
  const tokenHash = await sha256Hex(refreshToken);
  const row = await db
    .prepare(
      `SELECT r.api_token_id, r.client_id, r.user_id, r.scopes, r.client_name, r.expires_at, r.revoked_at, t.revoked_at AS api_revoked_at
       FROM oauth_refresh_tokens r JOIN api_tokens t ON t.id = r.api_token_id
       WHERE r.token_hash = ?`,
    )
    .bind(tokenHash)
    .first<{
      api_token_id: string;
      client_id: string;
      user_id: string;
      scopes: string;
      client_name: string;
      expires_at: number;
      revoked_at: number | null;
      api_revoked_at: number | null;
    }>();
  if (row && row.revoked_at) {
    await db
      .prepare(
        "UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL",
      )
      .bind(now, row.user_id, row.client_id)
      .run();
    await revokeToken(db, row.user_id, row.api_token_id);
    throw new OAuthError(
      "invalid_grant",
      "Refresh token is invalid, expired, or revoked.",
    );
  }
  if (
    !row ||
    row.api_revoked_at ||
    row.expires_at <= now ||
    row.client_id !== client.clientId
  ) {
    throw new OAuthError(
      "invalid_grant",
      "Refresh token is invalid, expired, or revoked.",
    );
  }
  const rotated = await db
    .prepare(
      "UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
    )
    .bind(now, tokenHash)
    .run();
  if ((rotated.meta?.changes ?? 0) !== 1) {
    throw new OAuthError("invalid_grant", "Refresh token was already used.");
  }
  await revokeToken(db, row.user_id, row.api_token_id);
  return issueTokenPair(
    db,
    {
      userId: row.user_id,
      clientId: row.client_id,
      clientName: row.client_name,
      scopes: parseScopes(row.scopes),
    },
    now,
  );
}

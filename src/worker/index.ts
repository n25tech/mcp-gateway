import { Hono } from "hono";
import type { UpstreamAuthType } from "../shared/types";
import {
  clearAuthCookies,
  formatCookie,
  generateRandomToken,
  getAuthClientId,
  getAuthenticatedUser,
  getAuthIssuer,
  isHttpsRequest,
  isLocalhostOrigin,
  parseCookieHeader,
  PKCE_COOKIE_NAME,
  REFRESH_COOKIE_NAME,
  setAuthCookies,
  timingSafeEqual,
  verifySameOrigin,
} from "./auth";
import { sha256Base64Url } from "./lib/crypto";
import { verifyN25Jwt } from "./lib/jwt-verify";
import {
  handleMcpDelete,
  handleMcpGet,
  handleMcpPost,
} from "./lib/mcp-gateway";
import { renderPrivacyPage, renderTermsPage } from "./lib/pages";
import {
  completeUpstreamOAuthCallback,
  startUpstreamOAuthFlow,
  syncUpstreamServer,
} from "./lib/upstream-client";
import {
  createUpstreamServer,
  deleteUpstreamServer,
  getUpstreamServerById,
  insertMissingDefaults,
  listRequestLogs,
  listUpstreamServers,
  normalizeSlug,
  toPublicServer,
  type UpstreamCredentials,
  updateUpstreamServer,
  validateSlug,
} from "./lib/upstream-store";
import { validateUpstreamUrl } from "./lib/url-safety";
import type { Env } from "./types";

const VALID_AUTH_TYPES: readonly UpstreamAuthType[] = [
  "oauth",
  "bearer",
  "headers",
  "none",
];

const MCP_CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, Accept, MCP-Protocol-Version, Mcp-Session-Id",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
};

const PROTECTED_RESOURCE_PATHS = new Set([
  "oauth-protected-resource",
  "oauth-protected-resource/api/mcp",
]);
const NO_STORE_HEADERS = { "Cache-Control": "no-store", Pragma: "no-cache" };

export const app = new Hono<{ Bindings: Env }>();

function withHeaders(
  response: Response,
  headers: Record<string, string>,
): Response {
  const next = new Response(response.body, response);
  for (const [key, value] of Object.entries(headers)) {
    next.headers.set(key, value);
  }
  return next;
}

function getClientIp(req: Request): string {
  return (
    req.headers.get("CF-Connecting-IP") ||
    req.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
    "local"
  );
}

async function checkRateLimit(
  limiter: Env["AUTH_LIMITER"],
  key: string,
): Promise<boolean> {
  if (!limiter) return true;
  const res = await limiter.limit({ key });
  return res.success;
}

const FORBIDDEN_CUSTOM_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "mcp-session-id",
  "proxy-authorization",
]);

function parseHeadersInput(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    const key = k.trim();
    if (!key || typeof v !== "string") return null;
    if (/[\r\n]/.test(key) || /[\r\n]/.test(v)) return null;
    if (FORBIDDEN_CUSTOM_HEADERS.has(key.toLowerCase())) return null;
    out[key] = v;
  }
  return out;
}

const DEFAULT_SECURITY_HEADERS: Record<string, string> = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

// === GLOBAL SECURITY HEADERS ===
app.use("*", async (c, next) => {
  await next();
  const nextRes = new Response(c.res.body, c.res);
  for (const [k, v] of Object.entries(DEFAULT_SECURITY_HEADERS)) {
    if (!nextRes.headers.has(k)) nextRes.headers.set(k, v);
  }
  if (!nextRes.headers.has("Content-Security-Policy")) {
    nextRes.headers.set(
      "Content-Security-Policy",
      "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
    );
  }
  c.res = nextRes;
});

// === OPEN CORS FOR CROSS-ORIGIN MCP ENDPOINT ===
app.use("/api/mcp", async (c, next) => {
  if (c.req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
  }
  await next();
  c.res = withHeaders(c.res, MCP_CORS_HEADERS);
});

// === HEALTH ===
app.get("/api/health", (c) => {
  const env = c.env ?? {};
  return c.json({
    ok: true,
    service: "mcp-gateway",
    version: "1.0.0",
    host: env.APP_HOST ?? "mcpgw.n25tech.com",
    authIssuer: getAuthIssuer(env),
    d1Configured: Boolean(env.DB),
    encryptionConfigured: Boolean(env.ENCRYPTION_KEY),
  });
});

// === AUTH: SESSION STATUS (STATELESS ES256 JWT VERIFICATION VIA auth.n25tech.com) ===
app.get("/api/auth/me", async (c) => {
  const authIssuer = getAuthIssuer(c.env);
  const user = await getAuthenticatedUser(c);
  return c.json(
    {
      authenticated: Boolean(user),
      authIssuer,
      user,
    },
    200,
    NO_STORE_HEADERS,
  );
});

// === AUTH: OPTION A PKCE LOGIN REDIRECT TO auth.n25tech.com ===
app.get("/api/auth/login", async (c) => {
  if (!(await checkRateLimit(c.env?.AUTH_LIMITER, `auth:${getClientIp(c.req.raw)}`))) {
    return c.json({ error: "Too many auth requests. Try again shortly." }, 429);
  }

  const issuer = getAuthIssuer(c.env);
  const clientId = getAuthClientId(c.env);
  const origin = new URL(c.req.url).origin;
  const redirectUri = `${origin}/api/auth/callback`;

  const state = generateRandomToken(24);
  const codeVerifier = generateRandomToken(48);
  const codeChallenge = await sha256Base64Url(codeVerifier);

  const authUrl = new URL(`${issuer}/oauth/authorize`);
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("scope", "app");
  authUrl.searchParams.set("resource", origin);
  authUrl.searchParams.set("state", state);

  c.header(
    "Set-Cookie",
    formatCookie(PKCE_COOKIE_NAME, `${state}:${codeVerifier}`, {
      maxAgeSec: 600,
      secure: isHttpsRequest(c.req.raw),
      httpOnly: true,
      sameSite: "Lax",
      path: "/api/auth/callback",
    }),
  );

  return c.redirect(authUrl.toString(), 302);
});

// === AUTH: OPTION A PKCE CALLBACK FROM auth.n25tech.com ===
app.get("/api/auth/callback", async (c) => {
  if (!(await checkRateLimit(c.env?.AUTH_LIMITER, `auth:${getClientIp(c.req.raw)}`))) {
    return c.redirect("/?auth_error=rate_limited", 302);
  }

  const url = new URL(c.req.url);
  const errParam = url.searchParams.get("error");
  if (errParam) {
    return c.redirect(`/?auth_error=${encodeURIComponent(errParam)}`, 302);
  }

  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");
  const cookies = parseCookieHeader(c.req.header("Cookie"));
  const pkceCookie = cookies[PKCE_COOKIE_NAME];

  // Clear one-time PKCE cookie
  c.header(
    "Set-Cookie",
    formatCookie(PKCE_COOKIE_NAME, "", {
      maxAgeSec: 0,
      secure: isHttpsRequest(c.req.raw),
      httpOnly: true,
      sameSite: "Lax",
      path: "/api/auth/callback",
    }),
  );

  if (!code || !returnedState || !pkceCookie) {
    return c.redirect("/?auth_error=invalid_state", 302);
  }

  const sep = pkceCookie.indexOf(":");
  if (sep === -1) {
    return c.redirect("/?auth_error=invalid_state", 302);
  }
  const expectedState = pkceCookie.slice(0, sep);
  const codeVerifier = pkceCookie.slice(sep + 1);
  if (!timingSafeEqual(expectedState, returnedState)) {
    return c.redirect("/?auth_error=state_mismatch", 302);
  }

  const issuer = getAuthIssuer(c.env);
  const clientId = getAuthClientId(c.env);
  const origin = url.origin;
  const redirectUri = `${origin}/api/auth/callback`;

  const tokenRes = await fetch(`${issuer}/oauth/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
      resource: origin,
    }).toString(),
    signal: AbortSignal.timeout(8000),
  });
  if (!tokenRes.ok) {
    return c.redirect("/?auth_error=token_exchange_failed", 302);
  }

  const tokenData = (await tokenRes.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
  };
  if (!tokenData.access_token) {
    return c.redirect("/?auth_error=missing_access_token", 302);
  }

  const verified = await verifyN25Jwt(tokenData.access_token, {
    issuer,
    expectedAudience: origin,
  });
  if (!verified) {
    return c.redirect("/?auth_error=invalid_jwt", 302);
  }

  setAuthCookies(c, {
    accessToken: tokenData.access_token,
    refreshToken: tokenData.refresh_token,
    expiresIn: tokenData.expires_in,
  });

  return c.redirect("/", 302);
});

// === AUTH: LOGOUT ===
app.post("/api/auth/logout", async (c) => {
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const cookies = parseCookieHeader(c.req.header("Cookie"));
  const refreshToken = cookies[REFRESH_COOKIE_NAME];
  if (refreshToken) {
    const issuer = getAuthIssuer(c.env);
    await fetch(`${issuer}/oauth/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: refreshToken }).toString(),
      signal: AbortSignal.timeout(4000),
    }).catch(() => {});
  }
  clearAuthCookies(c);
  return c.json({ ok: true });
});

// === UPSTREAM SERVERS MANAGEMENT (JWT COOKIE AUTH) ===
app.get("/api/servers", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);

  const records = await listUpstreamServers(db, user.id);
  const servers = await Promise.all(
    records.map((r) => toPublicServer(r, c.env?.ENCRYPTION_KEY)),
  );
  return c.json({ servers }, 200, NO_STORE_HEADERS);
});

app.post("/api/servers", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  if (!(await checkRateLimit(c.env?.WRITE_LIMITER, `write:${user.id}`))) {
    return c.json({ error: "Rate limit exceeded." }, 429);
  }

  let body: Record<string, unknown>;
  try {
    body = (await c.req.json()) as Record<string, unknown>;
  } catch {
    return c.json({ error: "Invalid JSON body." }, 400);
  }

  const name = typeof body.name === "string" ? body.name.trim() : "";
  const rawSlug =
    typeof body.slug === "string" && body.slug.trim() ? body.slug : name;
  const slug = normalizeSlug(rawSlug);
  const slugError = validateSlug(slug);
  if (!name || name.length > 60) {
    return c.json({ error: "Give the MCP server a name (1-60 chars)." }, 400);
  }
  if (slugError) return c.json({ error: slugError }, 400);

  const origin = new URL(c.req.url).origin;
  const urlCheck = validateUpstreamUrl(
    typeof body.url === "string" ? body.url : "",
    {
      selfOrigin: origin,
      blockedOrigins: [getAuthIssuer(c.env)],
      allowLocalhost: isLocalhostOrigin(c.req.url),
    },
  );
  if (!urlCheck.ok) return c.json({ error: urlCheck.error }, 400);

  const authType = (
    typeof body.authType === "string" ? body.authType : "oauth"
  ) as UpstreamAuthType;
  if (!VALID_AUTH_TYPES.includes(authType)) {
    return c.json({ error: "Invalid auth type." }, 400);
  }

  const credentials: UpstreamCredentials = {};
  if (
    authType === "bearer" &&
    typeof body.bearerToken === "string" &&
    body.bearerToken.trim()
  ) {
    credentials.bearerToken = body.bearerToken.trim();
  } else if (authType === "headers" && body.headers !== undefined) {
    const parsed = parseHeadersInput(body.headers);
    if (!parsed) {
      return c.json(
        { error: "Custom headers must be a JSON object of string key/values." },
        400,
      );
    }
    credentials.headers = parsed;
  } else if (
    authType === "oauth" &&
    typeof body.oauthClientSecret === "string" &&
    body.oauthClientSecret.trim()
  ) {
    credentials.oauthClientSecret = body.oauthClientSecret.trim();
  }

  if (Object.keys(credentials).length > 0 && !c.env?.ENCRYPTION_KEY) {
    return c.json(
      { error: "ENCRYPTION_KEY secret is not configured on this Worker." },
      503,
    );
  }

  try {
    // Ensure user profile exists before inserting custom server
    await listUpstreamServers(db, user.id);
    const created = await createUpstreamServer(
      db,
      user.id,
      {
        slug,
        name,
        description:
          typeof body.description === "string"
            ? body.description.trim().slice(0, 200)
            : "",
        url: urlCheck.url.toString(),
        enabled: body.enabled !== false,
        authType,
        credentials: Object.keys(credentials).length ? credentials : undefined,
        oauthClientId:
          typeof body.oauthClientId === "string" && body.oauthClientId.trim()
            ? body.oauthClientId.trim()
            : undefined,
      },
      c.env?.ENCRYPTION_KEY,
    );
    return c.json(
      { server: await toPublicServer(created, c.env?.ENCRYPTION_KEY) },
      201,
      NO_STORE_HEADERS,
    );
  } catch (error) {
    return c.json(
      { error: error instanceof Error ? error.message : "Could not add server." },
      400,
    );
  }
});

app.post("/api/servers/restore-defaults", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  if (!(await checkRateLimit(c.env?.WRITE_LIMITER, `write:${user.id}`))) {
    return c.json({ error: "Rate limit exceeded." }, 429);
  }

  await listUpstreamServers(db, user.id);
  const added = await insertMissingDefaults(db, user.id);
  const records = await listUpstreamServers(db, user.id);
  const servers = await Promise.all(
    records.map((r) => toPublicServer(r, c.env?.ENCRYPTION_KEY)),
  );
  return c.json({ added, servers }, 200, NO_STORE_HEADERS);
});

// === UPSTREAM OAUTH 2.1 CALLBACK ===
app.get("/api/servers/oauth/callback", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.redirect("/?oauth_error=db_not_configured", 302);
  const user = await getAuthenticatedUser(c);
  if (!user) {
    return c.redirect("/?oauth_error=not_signed_in", 302);
  }

  const url = new URL(c.req.url);
  const error = url.searchParams.get("error");
  if (error) {
    const desc = url.searchParams.get("error_description") || error;
    return c.redirect(`/?oauth_error=${encodeURIComponent(desc)}`, 302);
  }

  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state) {
    return c.redirect("/?oauth_error=missing_code_or_state", 302);
  }

  try {
    const completed = await completeUpstreamOAuthCallback(db, user.id, {
      code,
      state,
      gatewayOrigin: url.origin,
      encryptionKey: c.env?.ENCRYPTION_KEY,
      allowLocalhost: isLocalhostOrigin(c.req.url),
    });
    return c.redirect(
      `/?oauth_connected=${encodeURIComponent(completed.serverName)}`,
      302,
    );
  } catch (err) {
    const msg =
      err instanceof Error ? err.message : "Failed to complete OAuth connection.";
    return c.redirect(`/?oauth_error=${encodeURIComponent(msg)}`, 302);
  }
});

app.put("/api/servers/:id", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  if (!(await checkRateLimit(c.env?.WRITE_LIMITER, `write:${user.id}`))) {
    return c.json({ error: "Rate limit exceeded." }, 429);
  }

  const id = c.req.param("id");
  let body: Record<string, unknown>;
  try {
    body = (await c.req.json()) as Record<string, unknown>;
  } catch {
    return c.json({ error: "Invalid JSON body." }, 400);
  }

  let slug: string | undefined;
  if (typeof body.slug === "string") {
    slug = normalizeSlug(body.slug);
    const err = validateSlug(slug);
    if (err) return c.json({ error: err }, 400);
  }

  let url: string | undefined;
  if (typeof body.url === "string") {
    const urlCheck = validateUpstreamUrl(body.url, {
      selfOrigin: new URL(c.req.url).origin,
      blockedOrigins: [getAuthIssuer(c.env)],
      allowLocalhost: isLocalhostOrigin(c.req.url),
    });
    if (!urlCheck.ok) return c.json({ error: urlCheck.error }, 400);
    url = urlCheck.url.toString();
  }

  let authType: UpstreamAuthType | undefined;
  if (typeof body.authType === "string") {
    if (!VALID_AUTH_TYPES.includes(body.authType as UpstreamAuthType)) {
      return c.json({ error: "Invalid auth type." }, 400);
    }
    authType = body.authType as UpstreamAuthType;
  }

  let credentials: UpstreamCredentials | undefined;
  if (typeof body.bearerToken === "string" && body.bearerToken.trim()) {
    credentials = { bearerToken: body.bearerToken.trim() };
  } else if (body.headers !== undefined) {
    const parsed = parseHeadersInput(body.headers);
    if (!parsed) {
      return c.json(
        { error: "Custom headers must be a JSON object of string key/values." },
        400,
      );
    }
    credentials = { headers: parsed };
  } else if (
    typeof body.oauthClientSecret === "string" &&
    body.oauthClientSecret.trim()
  ) {
    credentials = { oauthClientSecret: body.oauthClientSecret.trim() };
  }

  if (credentials && !c.env?.ENCRYPTION_KEY) {
    return c.json(
      { error: "ENCRYPTION_KEY secret is not configured on this Worker." },
      503,
    );
  }

  let disabledTools: string[] | undefined;
  if (Array.isArray(body.disabledTools)) {
    disabledTools = body.disabledTools.filter(
      (t): t is string => typeof t === "string",
    );
  }

  try {
    const updated = await updateUpstreamServer(
      db,
      user.id,
      id,
      {
        slug,
        name:
          typeof body.name === "string" && body.name.trim()
            ? body.name.trim().slice(0, 60)
            : undefined,
        description:
          typeof body.description === "string"
            ? body.description.trim().slice(0, 200)
            : undefined,
        url,
        enabled: typeof body.enabled === "boolean" ? body.enabled : undefined,
        authType,
        credentials,
        clearCredentials: body.clearCredentials === true,
        oauthClientId:
          body.oauthClientId === null
            ? null
            : typeof body.oauthClientId === "string"
              ? body.oauthClientId.trim()
              : undefined,
        disabledTools,
      },
      c.env?.ENCRYPTION_KEY,
    );
    if (!updated) return c.json({ error: "Server not found." }, 404);
    return c.json(
      { server: await toPublicServer(updated, c.env?.ENCRYPTION_KEY) },
      200,
      NO_STORE_HEADERS,
    );
  } catch (error) {
    return c.json(
      { error: error instanceof Error ? error.message : "Could not update server." },
      400,
    );
  }
});

app.delete("/api/servers/:id", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  if (!(await checkRateLimit(c.env?.WRITE_LIMITER, `write:${user.id}`))) {
    return c.json({ error: "Rate limit exceeded." }, 429);
  }

  const deleted = await deleteUpstreamServer(db, user.id, c.req.param("id"));
  if (!deleted) return c.json({ error: "Server not found." }, 404);
  return c.json({ deleted: c.req.param("id") });
});

app.post("/api/servers/:id/sync", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  if (!(await checkRateLimit(c.env?.WRITE_LIMITER, `write:${user.id}`))) {
    return c.json({ error: "Rate limit exceeded." }, 429);
  }

  const server = await getUpstreamServerById(db, user.id, c.req.param("id"));
  if (!server) return c.json({ error: "Server not found." }, 404);

  const synced = await syncUpstreamServer(db, server, c.env?.ENCRYPTION_KEY, {
    allowLocalhost: isLocalhostOrigin(c.req.url),
  });
  const refreshed = await getUpstreamServerById(db, user.id, server.id);

  return c.json(
    {
      ok: synced.ok,
      error: synced.error,
      server: refreshed
        ? await toPublicServer(refreshed, c.env?.ENCRYPTION_KEY)
        : null,
    },
    200,
    NO_STORE_HEADERS,
  );
});

app.post("/api/servers/:id/oauth/start", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  if (!(await checkRateLimit(c.env?.WRITE_LIMITER, `write:${user.id}`))) {
    return c.json({ error: "Rate limit exceeded." }, 429);
  }
  if (!c.env?.ENCRYPTION_KEY) {
    return c.json(
      { error: "ENCRYPTION_KEY secret is not configured on this Worker." },
      503,
    );
  }

  const server = await getUpstreamServerById(db, user.id, c.req.param("id"));
  if (!server) return c.json({ error: "Server not found." }, 404);

  try {
    const gatewayOrigin = new URL(c.req.url).origin;
    const result = await startUpstreamOAuthFlow(
      db,
      server,
      gatewayOrigin,
      c.env.ENCRYPTION_KEY,
      {
        allowLocalhost: isLocalhostOrigin(c.req.url),
        blockedOrigins: [gatewayOrigin, getAuthIssuer(c.env)],
      },
    );
    return c.json(result, 200, NO_STORE_HEADERS);
  } catch (error) {
    return c.json(
      {
        error:
          error instanceof Error
            ? error.message
            : "Could not start upstream OAuth flow.",
      },
      400,
    );
  }
});

// === REQUEST LOGS ===
app.get("/api/logs", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  return c.json(
    { logs: await listRequestLogs(db, user.id, 50) },
    200,
    NO_STORE_HEADERS,
  );
});

// === RFC 9728 PROTECTED RESOURCE METADATA (DELEGATES OAUTH 2.1 TO auth.n25tech.com) ===
app.options("/.well-known/*", () => {
  return new Response(null, { status: 204, headers: MCP_CORS_HEADERS });
});

app.get("/.well-known/*", (c) => {
  const url = new URL(c.req.url);
  const subPath = url.pathname
    .replace(/^\/\.well-known\/?/, "")
    .replace(/\/+$/, "");
  const headers = { ...MCP_CORS_HEADERS, "Cache-Control": "no-cache" };

  if (PROTECTED_RESOURCE_PATHS.has(subPath)) {
    return Response.json(
      {
        resource: `${url.origin}/api/mcp`,
        authorization_servers: [getAuthIssuer(c.env)],
        scopes_supported: ["read", "write"],
        bearer_methods_supported: ["header"],
      },
      { headers },
    );
  }
  return new Response("Not found", { status: 404, headers });
});

// === LEGAL PAGES ===
app.get("/privacy", () => renderPrivacyPage());
app.get("/terms", () => renderTermsPage());

// === GATEWAY MCP SERVER (/api/mcp) ===
app.post("/api/mcp", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!(await checkRateLimit(c.env?.MCP_LIMITER, `mcp:${getClientIp(c.req.raw)}`))) {
    return Response.json(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32002, message: "Rate limit exceeded. Try again shortly." },
      },
      { status: 429, headers: NO_STORE_HEADERS },
    );
  }
  return handleMcpPost(db, c.req.raw, {
    authIssuer: getAuthIssuer(c.env),
    encryptionKey: c.env?.ENCRYPTION_KEY,
    allowLocalhost: isLocalhostOrigin(c.req.url),
  });
});

app.get("/api/mcp", async (c) => {
  return handleMcpGet(c.req.raw, { authIssuer: getAuthIssuer(c.env) });
});

app.delete("/api/mcp", () => handleMcpDelete());

// === FALLBACK TO STATIC SPA ASSETS ===
app.all("*", async (c) => {
  if (c.env?.ASSETS) {
    return c.env.ASSETS.fetch(c.req.raw);
  }
  return c.json({ error: "Not found" }, 404);
});

export default app;

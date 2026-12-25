import { Hono } from "hono";
import type { UpstreamAuthType } from "../shared/types";
import {
  createSessionForUser,
  formatCookie,
  generateRandomToken,
  getAuthenticatedUser,
  isAuthConfigured,
  isHttpsRequest,
  isLocalhostOrigin,
  OAUTH_STATE_COOKIE_NAME,
  parseCookieHeader,
  revokeSession,
  SESSION_COOKIE_NAME,
  timingSafeEqual,
  verifySameOrigin,
} from "./auth";
import { escapeHtml, randomSecret } from "./lib/crypto";
import {
  handleMcpDelete,
  handleMcpGet,
  handleMcpPost,
} from "./lib/mcp-gateway";
import {
  authenticateOAuthClient,
  authorizationServerMetadata,
  createAuthorizationCode,
  defaultLevelForScope,
  exchangeAuthorizationCode,
  exchangeRefreshToken,
  getClient,
  isValidCodeChallenge,
  isValidResource,
  OAUTH_CORS_HEADERS,
  OAuthError,
  type OAuthClient,
  protectedResourceMetadata,
  registerClient,
  scopesForLevel,
} from "./lib/oauth";
import {
  oauthHtmlPage,
  renderOAuthConsentPage,
  renderOAuthSignInPage,
  renderPrivacyPage,
  renderTermsPage,
} from "./lib/pages";
import {
  createToken,
  listTokens,
  revokeToken,
  SCOPES,
  type TokenScope,
} from "./lib/tokens";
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
import type { AuthUser, D1DatabaseLike, Env } from "./types";

const SESSION_MAX_AGE_SEC = 30 * 86400;
const OAUTH_RETURN_COOKIE_NAME = "mcpgw_oauth_return";
const OAUTH_CSRF_COOKIE_NAME = "mcpgw_oauth_csrf";
const MAX_OAUTH_BODY_BYTES = 16 * 1024;
const TOKEN_EXPIRY_DAYS = [30, 90, 365, 0];
const VALID_AUTH_TYPES: readonly UpstreamAuthType[] = [
  "oauth",
  "bearer",
  "headers",
  "none",
];

const OPEN_MCP_PATHS = new Set([
  "/api/mcp",
  "/api/oauth/register",
  "/api/oauth/token",
]);
const PROTECTED_RESOURCE_PATHS = new Set([
  "oauth-protected-resource",
  "oauth-protected-resource/api/mcp",
]);
const AUTH_SERVER_PATHS = new Set([
  "oauth-authorization-server",
  "oauth-authorization-server/api/mcp",
  "openid-configuration",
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

function isSafeOAuthReturnPath(path: string | null | undefined): path is string {
  return Boolean(
    path &&
      (path === "/api/oauth/authorize" ||
        path.startsWith("/api/oauth/authorize?")) &&
      !/[\r\n\\]/.test(path) &&
      path.length <= 2048,
  );
}

function parseHeadersInput(raw: unknown): Record<string, string> | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    const key = k.trim();
    if (!key || typeof v !== "string") return null;
    if (/[\r\n]/.test(key) || /[\r\n]/.test(v)) return null;
    out[key] = v;
  }
  return out;
}

// === OPEN CORS FOR CROSS-ORIGIN MCP & OAUTH PROTOCOL ENDPOINTS ===
app.use("/api/*", async (c, next) => {
  const pathname = new URL(c.req.url).pathname;
  if (!OPEN_MCP_PATHS.has(pathname)) {
    await next();
    return;
  }
  if (c.req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: OAUTH_CORS_HEADERS });
  }
  await next();
  c.res = withHeaders(c.res, OAUTH_CORS_HEADERS);
});

// === HEALTH ===
app.get("/api/health", (c) => {
  const env = c.env ?? {};
  return c.json({
    ok: true,
    service: "mcp-gateway",
    version: "1.0.0",
    host: env.APP_HOST ?? "mcpgw.n25tech.com",
    authEnabled: isAuthConfigured(env),
    d1Configured: Boolean(env.DB),
    encryptionConfigured: Boolean(env.ENCRYPTION_KEY),
  });
});

// === AUTH: SESSION STATUS ===
app.get("/api/auth/me", async (c) => {
  const env = c.env ?? {};
  const authEnabled = isAuthConfigured(env);
  const user = await getAuthenticatedUser(c);
  if (!user) {
    return c.json(
      { authenticated: false, authEnabled, user: null },
      200,
      NO_STORE_HEADERS,
    );
  }
  return c.json(
    { authenticated: true, authEnabled, user },
    200,
    NO_STORE_HEADERS,
  );
});

// === AUTH: GOOGLE OAUTH START ===
app.get("/api/auth/google/start", async (c) => {
  const env = c.env ?? {};
  if (!isAuthConfigured(env)) {
    return c.json(
      { error: "Google sign-in is not configured on this deployment yet." },
      503,
    );
  }
  if (!(await checkRateLimit(env.AUTH_LIMITER, `auth:${getClientIp(c.req.raw)}`))) {
    return c.json({ error: "Too many auth requests. Try again shortly." }, 429);
  }

  const stateNonce = generateRandomToken(32);
  const origin = new URL(c.req.url).origin;
  const redirectUri = `${origin}/api/auth/callback`;

  const googleUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  googleUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID!);
  googleUrl.searchParams.set("redirect_uri", redirectUri);
  googleUrl.searchParams.set("response_type", "code");
  googleUrl.searchParams.set("scope", "openid email profile");
  googleUrl.searchParams.set("state", stateNonce);
  googleUrl.searchParams.set("prompt", "select_account");

  const secure = isHttpsRequest(c.req.raw);
  c.header(
    "Set-Cookie",
    formatCookie(OAUTH_STATE_COOKIE_NAME, stateNonce, {
      maxAgeSec: 600,
      secure,
      httpOnly: true,
      sameSite: "Lax",
    }),
  );
  const returnTo = new URL(c.req.url).searchParams.get("return_to");
  if (isSafeOAuthReturnPath(returnTo)) {
    c.header(
      "Set-Cookie",
      formatCookie(OAUTH_RETURN_COOKIE_NAME, returnTo, {
        maxAgeSec: 600,
        secure,
        httpOnly: true,
        sameSite: "Lax",
      }),
      { append: true },
    );
  }
  return c.redirect(googleUrl.toString(), 302);
});

// === AUTH: GOOGLE OAUTH CALLBACK ===
app.get("/api/auth/callback", async (c) => {
  const env = c.env ?? {};
  if (!isAuthConfigured(env)) {
    return c.redirect("/?auth_error=not_configured", 302);
  }
  if (!(await checkRateLimit(env.AUTH_LIMITER, `auth:${getClientIp(c.req.raw)}`))) {
    return c.redirect("/?auth_error=rate_limited", 302);
  }

  const url = new URL(c.req.url);
  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");
  const cookies = parseCookieHeader(c.req.header("Cookie"));
  const cookieState = cookies[OAUTH_STATE_COOKIE_NAME];

  if (!code || !returnedState || !cookieState) {
    return c.redirect("/?auth_error=invalid_state", 302);
  }
  if (!timingSafeEqual(cookieState, returnedState)) {
    return c.redirect("/?auth_error=state_mismatch", 302);
  }

  const redirectUri = `${url.origin}/api/auth/callback`;
  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID!,
      client_secret: env.GOOGLE_CLIENT_SECRET!,
      redirect_uri: redirectUri,
      grant_type: "authorization_code",
    }),
  });
  if (!tokenRes.ok) {
    return c.redirect("/?auth_error=token_exchange_failed", 302);
  }

  const tokenData = (await tokenRes.json()) as { access_token?: string };
  if (!tokenData.access_token) {
    return c.redirect("/?auth_error=missing_access_token", 302);
  }

  const profileRes = await fetch(
    "https://openidconnect.googleapis.com/v1/userinfo",
    {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    },
  );
  if (!profileRes.ok) {
    return c.redirect("/?auth_error=profile_failed", 302);
  }

  const profile = (await profileRes.json()) as {
    sub?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
    picture?: string;
  };
  if (!profile.sub || !profile.email || profile.email_verified === false) {
    return c.redirect("/?auth_error=unverified_email", 302);
  }

  const user: AuthUser = {
    id: `google:${profile.sub}`,
    email: profile.email.toLowerCase(),
    name: profile.name || profile.email.split("@")[0],
    avatarUrl: profile.picture,
  };

  const { token } = await createSessionForUser(env, user);
  const secure = isHttpsRequest(c.req.raw);

  c.header(
    "Set-Cookie",
    formatCookie(OAUTH_STATE_COOKIE_NAME, "", {
      maxAgeSec: 0,
      secure,
      httpOnly: true,
      sameSite: "Lax",
    }),
  );
  c.header(
    "Set-Cookie",
    formatCookie(SESSION_COOKIE_NAME, token, {
      maxAgeSec: SESSION_MAX_AGE_SEC,
      secure,
      httpOnly: true,
      sameSite: "Lax",
    }),
    { append: true },
  );

  const returnTo = cookies[OAUTH_RETURN_COOKIE_NAME];
  if (returnTo) {
    c.header(
      "Set-Cookie",
      formatCookie(OAUTH_RETURN_COOKIE_NAME, "", {
        maxAgeSec: 0,
        secure,
        httpOnly: true,
        sameSite: "Lax",
      }),
      { append: true },
    );
  }

  return c.redirect(isSafeOAuthReturnPath(returnTo) ? returnTo : "/", 302);
});

// === AUTH: LOGOUT ===
app.post("/api/auth/logout", async (c) => {
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  await revokeSession(c);
  c.header(
    "Set-Cookie",
    formatCookie(SESSION_COOKIE_NAME, "", {
      maxAgeSec: 0,
      secure: isHttpsRequest(c.req.raw),
      httpOnly: true,
      sameSite: "Lax",
    }),
  );
  return c.json({ ok: true });
});

// === UPSTREAM SERVERS MANAGEMENT (SESSION AUTH) ===
app.get("/api/servers", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);

  const records = await listUpstreamServers(db, user.id);
  const servers = await Promise.all(
    records.map((r) => toPublicServer(r, c.env?.ENCRYPTION_KEY)),
  );
  return Response.json({ servers }, { headers: NO_STORE_HEADERS });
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
  if (authType === "bearer" && typeof body.bearerToken === "string" && body.bearerToken.trim()) {
    credentials.bearerToken = body.bearerToken.trim();
  } else if (authType === "headers" && body.headers !== undefined) {
    const parsed = parseHeadersInput(body.headers);
    if (!parsed) return c.json({ error: "Custom headers must be a JSON object of string key/values." }, 400);
    credentials.headers = parsed;
  } else if (authType === "oauth" && typeof body.oauthClientSecret === "string" && body.oauthClientSecret.trim()) {
    credentials.oauthClientSecret = body.oauthClientSecret.trim();
  }

  if (Object.keys(credentials).length > 0 && !c.env?.ENCRYPTION_KEY) {
    return c.json(
      { error: "ENCRYPTION_KEY secret is not configured on this Worker." },
      503,
    );
  }

  try {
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
    return Response.json(
      { server: await toPublicServer(created, c.env?.ENCRYPTION_KEY) },
      { status: 201, headers: NO_STORE_HEADERS },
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

  const added = await insertMissingDefaults(db, user.id);
  const records = await listUpstreamServers(db, user.id);
  const servers = await Promise.all(
    records.map((r) => toPublicServer(r, c.env?.ENCRYPTION_KEY)),
  );
  return Response.json({ added, servers }, { headers: NO_STORE_HEADERS });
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
      return c.json({ error: "Custom headers must be a JSON object of string key/values." }, 400);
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
    return Response.json(
      { server: await toPublicServer(updated, c.env?.ENCRYPTION_KEY) },
      { headers: NO_STORE_HEADERS },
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

  const server = await getUpstreamServerById(db, user.id, c.req.param("id"));
  if (!server) return c.json({ error: "Server not found." }, 404);

  const synced = await syncUpstreamServer(db, server, c.env?.ENCRYPTION_KEY, {
    allowLocalhost: isLocalhostOrigin(c.req.url),
  });
  const refreshed = await getUpstreamServerById(db, user.id, server.id);

  return Response.json(
    {
      ok: synced.ok,
      error: synced.error,
      server: refreshed
        ? await toPublicServer(refreshed, c.env?.ENCRYPTION_KEY)
        : null,
    },
    { headers: NO_STORE_HEADERS },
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
  if (!c.env?.ENCRYPTION_KEY) {
    return c.json(
      { error: "ENCRYPTION_KEY secret is not configured on this Worker." },
      503,
    );
  }

  const server = await getUpstreamServerById(db, user.id, c.req.param("id"));
  if (!server) return c.json({ error: "Server not found." }, 404);

  try {
    const result = await startUpstreamOAuthFlow(
      db,
      server,
      new URL(c.req.url).origin,
      c.env.ENCRYPTION_KEY,
      { allowLocalhost: isLocalhostOrigin(c.req.url) },
    );
    return Response.json(result, { headers: NO_STORE_HEADERS });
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

// === REQUEST LOGS (SESSION AUTH) ===
app.get("/api/logs", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  return Response.json(
    { logs: await listRequestLogs(db, user.id, 50) },
    { headers: NO_STORE_HEADERS },
  );
});

// === GATEWAY ACCESS TOKENS (SESSION AUTH) ===
app.get("/api/tokens", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  return Response.json(
    { tokens: await listTokens(db, user.id) },
    { headers: NO_STORE_HEADERS },
  );
});

app.post("/api/tokens", async (c) => {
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

  let body: { name?: unknown; scopes?: unknown; expiresInDays?: unknown } | null =
    null;
  try {
    body = (await c.req.json()) as {
      name?: unknown;
      scopes?: unknown;
      expiresInDays?: unknown;
    };
  } catch {
    body = null;
  }

  const name = body && typeof body.name === "string" ? body.name.trim() : "";
  const rawScopes = body && Array.isArray(body.scopes) ? body.scopes : [];
  const scopes: TokenScope[] = SCOPES.filter((s) => rawScopes.includes(s));
  const expiresInDays = body ? Number(body.expiresInDays) : NaN;

  if (!name || name.length > 60) {
    return c.json({ error: "Give the token a name of up to 60 characters." }, 400);
  }
  if (!scopes.includes("read") || scopes.length !== rawScopes.length) {
    return c.json({ error: "Invalid access level." }, 400);
  }
  if (!TOKEN_EXPIRY_DAYS.includes(expiresInDays)) {
    return c.json({ error: "Invalid expiry." }, 400);
  }

  try {
    return Response.json(
      await createToken(db, user.id, { name, scopes, expiresInDays }),
      { headers: NO_STORE_HEADERS },
    );
  } catch (error) {
    if (error instanceof RangeError) {
      return c.json({ error: error.message }, 400);
    }
    throw error;
  }
});

app.delete("/api/tokens", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!verifySameOrigin(c.req.raw)) {
    return c.json({ error: "Cross-origin request blocked" }, 403);
  }
  const user = await getAuthenticatedUser(c);
  if (!user) return c.json({ error: "Not signed in" }, 401);
  const id = new URL(c.req.url).searchParams.get("id");
  if (!id || !(await revokeToken(db, user.id, id))) {
    return c.json({ error: "No such token" }, 404);
  }
  return c.json({ revoked: id });
});

// === OAUTH 2.1 DISCOVERY (/.well-known/*) ===
app.options("/.well-known/*", () => {
  return new Response(null, { status: 204, headers: OAUTH_CORS_HEADERS });
});

app.get("/.well-known/*", (c) => {
  const url = new URL(c.req.url);
  const subPath = url.pathname
    .replace(/^\/\.well-known\/?/, "")
    .replace(/\/+$/, "");
  const headers = { ...OAUTH_CORS_HEADERS, "Cache-Control": "no-cache" };

  if (PROTECTED_RESOURCE_PATHS.has(subPath)) {
    return Response.json(protectedResourceMetadata(url.origin), { headers });
  }
  if (AUTH_SERVER_PATHS.has(subPath)) {
    return Response.json(authorizationServerMetadata(url.origin), { headers });
  }
  return new Response("Not found", { status: 404, headers });
});

// === LEGAL PAGES ===
app.get("/privacy", () => renderPrivacyPage());
app.get("/terms", () => renderTermsPage());

// === GATEWAY OAUTH 2.1 SERVER (DCR, AUTHORIZE, TOKEN) ===
type AuthValidationResult =
  | { ok: false; pageError: string }
  | {
      ok: false;
      redirectError: readonly [string, string];
      client: OAuthClient;
      redirectUri: string;
    }
  | { ok: true; client: OAuthClient; redirectUri: string };

async function validateOAuthAuthorizeRequest(
  db: D1DatabaseLike,
  origin: string,
  params: Record<string, string>,
): Promise<AuthValidationResult> {
  const client = await getClient(db, params.client_id);
  if (!client) {
    return {
      ok: false,
      pageError: "Unknown OAuth client. Try reconnecting from your AI assistant.",
    };
  }
  const redirectUri = params.redirect_uri;
  if (!redirectUri || !client.redirectUris.includes(redirectUri)) {
    return { ok: false, pageError: "Invalid redirect_uri for this client." };
  }
  if (params.response_type !== "code") {
    return {
      ok: false,
      redirectError: [
        "unsupported_response_type",
        "Only response_type=code is supported.",
      ] as const,
      client,
      redirectUri,
    };
  }
  if (
    !isValidCodeChallenge(params.code_challenge) ||
    params.code_challenge_method !== "S256"
  ) {
    return {
      ok: false,
      redirectError: [
        "invalid_request",
        "PKCE with code_challenge_method=S256 is required.",
      ] as const,
      client,
      redirectUri,
    };
  }
  if (!isValidResource(params.resource, origin)) {
    return {
      ok: false,
      redirectError: ["invalid_target", "Unknown resource URI."] as const,
      client,
      redirectUri,
    };
  }
  return { ok: true, client, redirectUri };
}

function redirectWithParams(
  redirectUri: string,
  params: Record<string, string | undefined | null>,
  extraHeaders: Record<string, string> = {},
): Response {
  const url = new URL(redirectUri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      url.searchParams.set(key, value);
    }
  }
  return new Response(null, {
    status: 302,
    headers: {
      Location: url.toString(),
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

async function readTokenParams(
  request: Request,
): Promise<Record<string, string> | null> {
  const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
  const raw = await request.text();
  if (new TextEncoder().encode(raw).length > MAX_OAUTH_BODY_BYTES) return null;
  if (contentType.includes("application/json")) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === "string") out[k] = v;
      }
      return out;
    } catch {
      return null;
    }
  }
  const params: Record<string, string> = {};
  for (const [key, value] of new URLSearchParams(raw)) params[key] = value;
  return params;
}

app.post("/api/oauth/register", async (c) => {
  const db = c.env?.DB;
  if (!db) {
    return c.json(
      { error: "server_error", error_description: "D1 database not configured." },
      503,
    );
  }
  if (!(await checkRateLimit(c.env?.AUTH_LIMITER, `dcr:${getClientIp(c.req.raw)}`))) {
    return Response.json(
      {
        error: "temporarily_unavailable",
        error_description: "Too many registration requests.",
      },
      { status: 429 },
    );
  }
  const raw = await c.req.raw.text();
  if (new TextEncoder().encode(raw).length > MAX_OAUTH_BODY_BYTES) {
    return Response.json(
      {
        error: "invalid_client_metadata",
        error_description: "Registration payload too large.",
      },
      { status: 413 },
    );
  }
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    return Response.json(
      {
        error: "invalid_client_metadata",
        error_description: "Request body must be valid JSON.",
      },
      { status: 400 },
    );
  }
  try {
    const registered = await registerClient(db, body);
    return Response.json(registered, { status: 201, headers: NO_STORE_HEADERS });
  } catch (error) {
    if (error instanceof OAuthError) {
      return Response.json(
        { error: error.error, error_description: error.description },
        { status: error.status },
      );
    }
    return Response.json(
      { error: "server_error", error_description: "Registration failed." },
      { status: 500 },
    );
  }
});

app.get("/api/oauth/authorize", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  const url = new URL(c.req.url);
  const params = Object.fromEntries(url.searchParams);
  const checked = await validateOAuthAuthorizeRequest(db, url.origin, params);
  if (!checked.ok) {
    if ("pageError" in checked) {
      return oauthHtmlPage(
        "Cannot connect",
        `<h1>Cannot connect</h1><p>${escapeHtml(checked.pageError)}</p>`,
        { status: 400 },
      );
    }
    return redirectWithParams(checked.redirectUri, {
      error: checked.redirectError[0],
      error_description: checked.redirectError[1],
      state: params.state,
    });
  }

  const user = await getAuthenticatedUser(c);
  if (!user) {
    const returnPath = `${url.pathname}${url.search}`;
    return renderOAuthSignInPage(
      checked.client.clientName,
      returnPath,
      isAuthConfigured(c.env ?? {}),
    );
  }

  const servers = await listUpstreamServers(db, user.id);
  const enabledNames = servers.filter((s) => s.enabled).map((s) => s.name);

  const csrf = randomSecret("", 24);
  const csrfCookie = formatCookie(OAUTH_CSRF_COOKIE_NAME, csrf, {
    maxAgeSec: 600,
    secure: isHttpsRequest(c.req.raw),
    httpOnly: true,
    sameSite: "Lax",
    path: "/api/oauth/authorize",
  });
  return renderOAuthConsentPage({
    clientName: checked.client.clientName,
    userLabel: user.email || user.id,
    enabledServerNames: enabledNames,
    params,
    csrf,
    defaultLevel: defaultLevelForScope(params.scope),
    csrfCookieHeader: csrfCookie,
  });
});

app.post("/api/oauth/authorize", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  if (!(await checkRateLimit(c.env?.AUTH_LIMITER, `oauth_auth:${getClientIp(c.req.raw)}`))) {
    return oauthHtmlPage(
      "Too many requests",
      "<h1>Too many requests</h1><p>Please wait a moment and try again.</p>",
      { status: 429 },
    );
  }
  const url = new URL(c.req.url);
  const origin = c.req.header("Origin");
  if (origin && origin !== "null" && origin !== url.origin) {
    return oauthHtmlPage(
      "Invalid origin",
      "<h1>Invalid request origin</h1><p>Please start the connection again from your AI assistant.</p>",
      { status: 403 },
    );
  }
  const form = await c.req.raw.formData();
  const params: Record<string, string> = {};
  for (const [key, value] of form.entries()) {
    if (typeof value === "string") params[key] = value;
  }
  const checked = await validateOAuthAuthorizeRequest(db, url.origin, params);
  if (!checked.ok) {
    if ("pageError" in checked) {
      return oauthHtmlPage(
        "Cannot connect",
        `<h1>Cannot connect</h1><p>${escapeHtml(checked.pageError)}</p>`,
        { status: 400 },
      );
    }
    return redirectWithParams(checked.redirectUri, {
      error: checked.redirectError[0],
      error_description: checked.redirectError[1],
      state: params.state,
    });
  }

  const user = await getAuthenticatedUser(c);
  if (!user) {
    return oauthHtmlPage(
      "Session expired",
      "<h1>Session expired</h1><p>Please go back and sign in to MCP Gateway again.</p>",
      { status: 401 },
    );
  }

  const cookies = parseCookieHeader(c.req.header("Cookie"));
  const csrfCookie = cookies[OAUTH_CSRF_COOKIE_NAME];
  if (!csrfCookie || !params.csrf || !timingSafeEqual(csrfCookie, params.csrf)) {
    return oauthHtmlPage(
      "Invalid request",
      "<h1>Authorization expired</h1><p>Please start the connection again from your AI assistant.</p>",
      { status: 403 },
    );
  }

  const clearCsrf = {
    "Set-Cookie": formatCookie(OAUTH_CSRF_COOKIE_NAME, "", {
      maxAgeSec: 0,
      secure: isHttpsRequest(c.req.raw),
      httpOnly: true,
      sameSite: "Lax",
      path: "/api/oauth/authorize",
    }),
  };

  if (params.decision !== "allow") {
    return redirectWithParams(
      checked.redirectUri,
      {
        error: "access_denied",
        error_description: "The user declined access.",
        state: params.state,
      },
      clearCsrf,
    );
  }

  const scopes = scopesForLevel(params.level);
  const code = await createAuthorizationCode(db, {
    clientId: checked.client.clientId,
    userId: user.id,
    redirectUri: checked.redirectUri,
    codeChallenge: params.code_challenge,
    scopes,
    clientName: checked.client.clientName,
    resource: params.resource || `${url.origin}/api/mcp`,
  });
  return redirectWithParams(
    checked.redirectUri,
    { code, state: params.state },
    clearCsrf,
  );
});

app.post("/api/oauth/token", async (c) => {
  const db = c.env?.DB;
  if (!db) {
    return c.json(
      { error: "server_error", error_description: "D1 database not configured." },
      503,
    );
  }
  if (!(await checkRateLimit(c.env?.AUTH_LIMITER, `oauth_token:${getClientIp(c.req.raw)}`))) {
    return Response.json(
      {
        error: "temporarily_unavailable",
        error_description: "Too many token requests.",
      },
      { status: 429, headers: NO_STORE_HEADERS },
    );
  }
  const params = await readTokenParams(c.req.raw);
  if (!params) {
    return Response.json(
      { error: "invalid_request", error_description: "Malformed request body." },
      { status: 400, headers: NO_STORE_HEADERS },
    );
  }
  try {
    const client = await authenticateOAuthClient(db, c.req.raw, params);
    const grantType = params.grant_type;
    let payload: unknown;
    if (grantType === "authorization_code") {
      payload = await exchangeAuthorizationCode(db, {
        client,
        code: params.code,
        redirectUri: params.redirect_uri,
        codeVerifier: params.code_verifier,
        resource: params.resource,
      });
    } else if (grantType === "refresh_token") {
      payload = await exchangeRefreshToken(db, {
        client,
        refreshToken: params.refresh_token,
      });
    } else {
      throw new OAuthError(
        "unsupported_grant_type",
        "grant_type must be authorization_code or refresh_token.",
      );
    }
    return Response.json(payload, { status: 200, headers: NO_STORE_HEADERS });
  } catch (error) {
    if (error instanceof OAuthError) {
      return Response.json(
        { error: error.error, error_description: error.description },
        {
          status: error.status,
          headers: {
            ...NO_STORE_HEADERS,
            ...(error.status === 401
              ? { "WWW-Authenticate": 'Basic realm="mcpgw"' }
              : {}),
          },
        },
      );
    }
    return Response.json(
      { error: "server_error", error_description: "Token exchange failed." },
      { status: 500, headers: NO_STORE_HEADERS },
    );
  }
});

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
    encryptionKey: c.env?.ENCRYPTION_KEY,
    allowLocalhost: isLocalhostOrigin(c.req.url),
  });
});

app.get("/api/mcp", async (c) => {
  const db = c.env?.DB;
  if (!db) return c.json({ error: "D1 database not configured" }, 503);
  return handleMcpGet(db, c.req.raw);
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

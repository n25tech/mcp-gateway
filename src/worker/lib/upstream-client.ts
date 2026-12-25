import type { McpTool } from "../../shared/types";
import type { D1DatabaseLike } from "../types";
import {
  decryptJson,
  encryptJson,
  randomSecret,
  sha256Base64Url,
  sha256Hex,
} from "./crypto";
import {
  decryptServerCredentials,
  getUpstreamServerById,
  saveUpstreamOAuthTokens,
  saveUpstreamSyncResult,
  type UpstreamCapabilities,
  type UpstreamCredentials,
  type UpstreamOAuthMeta,
  type UpstreamServerRecord,
} from "./upstream-store";
import { validateUpstreamUrl } from "./url-safety";

const MCP_PROTOCOL_VERSION = "2025-11-25";
const UPSTREAM_TIMEOUT_MS = 12_000;
const MAX_UPSTREAM_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB response cap
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const TOKEN_REFRESH_SKEW_MS = 60 * 1000;

async function readTextCapped(
  res: Response,
  maxBytes = MAX_UPSTREAM_RESPONSE_BYTES,
): Promise<string> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new UpstreamRpcError("Upstream MCP response exceeded 2 MB size limit.");
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new UpstreamRpcError("Upstream MCP response exceeded 2 MB size limit.");
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(merged);
}

export class UpstreamAuthError extends Error {
  status: number;
  wwwAuthenticate: string | null;
  constructor(message: string, status = 401, wwwAuthenticate: string | null = null) {
    super(message);
    this.status = status;
    this.wwwAuthenticate = wwwAuthenticate;
  }
}

export class UpstreamRpcError extends Error {
  code: number;
  constructor(message: string, code = -32000) {
    super(message);
    this.code = code;
  }
}

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: string | number | null;
  result?: unknown;
  error?: { code?: number; message?: string; data?: unknown };
}

function buildAuthHeaders(
  server: UpstreamServerRecord,
  creds: UpstreamCredentials,
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (server.authType === "bearer" && creds.bearerToken) {
    headers.Authorization = `Bearer ${creds.bearerToken}`;
  } else if (server.authType === "oauth" && creds.oauthAccessToken) {
    headers.Authorization = `Bearer ${creds.oauthAccessToken}`;
  } else if (server.authType === "headers" && creds.headers) {
    for (const [k, v] of Object.entries(creds.headers)) {
      if (k && typeof v === "string") {
        headers[k] = v;
      }
    }
  }
  return headers;
}

/**
 * Parses a Streamable HTTP MCP response — supports both application/json and text/event-stream (SSE).
 */
async function parseMcpResponse(
  res: Response,
  expectedId: string | number,
): Promise<JsonRpcResponse> {
  const contentType = (res.headers.get("content-type") || "").toLowerCase();
  const text = await readTextCapped(res, MAX_UPSTREAM_RESPONSE_BYTES);
  if (!text.trim()) {
    throw new UpstreamRpcError("Upstream MCP server returned an empty response.");
  }

  if (contentType.includes("text/event-stream")) {
    const messages: JsonRpcResponse[] = [];
    let dataLines: string[] = [];
    for (const rawLine of text.split(/\r?\n/)) {
      if (rawLine.startsWith("data:")) {
        dataLines.push(rawLine.slice(5).trimStart());
      } else if (rawLine === "" && dataLines.length) {
        const payload = dataLines.join("\n").trim();
        dataLines = [];
        if (!payload || payload === "[DONE]") continue;
        try {
          const parsed = JSON.parse(payload) as JsonRpcResponse | JsonRpcResponse[];
          if (Array.isArray(parsed)) messages.push(...parsed);
          else messages.push(parsed);
        } catch {
          // ignore non-JSON SSE events
        }
      }
    }
    if (dataLines.length) {
      const payload = dataLines.join("\n").trim();
      try {
        const parsed = JSON.parse(payload) as JsonRpcResponse | JsonRpcResponse[];
        if (Array.isArray(parsed)) messages.push(...parsed);
        else messages.push(parsed);
      } catch {
        // ignore
      }
    }
    const matched =
      messages.find((m) => m.id === expectedId) ??
      messages.find((m) => "result" in m || "error" in m);
    if (!matched) {
      throw new UpstreamRpcError(
        "Upstream SSE stream did not contain a JSON-RPC result.",
      );
    }
    return matched;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new UpstreamRpcError(
      `Upstream MCP server returned non-JSON response (HTTP ${res.status}).`,
    );
  }
  if (Array.isArray(parsed)) {
    const matched = (parsed as JsonRpcResponse[]).find(
      (m) => m.id === expectedId,
    );
    if (!matched) {
      throw new UpstreamRpcError("Upstream batch reply missing matching id.");
    }
    return matched;
  }
  return parsed as JsonRpcResponse;
}

async function postJsonRpc(
  url: string,
  authHeaders: Record<string, string>,
  payload: Record<string, unknown>,
  {
    sessionId,
    timeoutMs = UPSTREAM_TIMEOUT_MS,
    fetchImpl = fetch,
  }: { sessionId?: string | null; timeoutMs?: number; fetchImpl?: typeof fetch } = {},
): Promise<{ response: JsonRpcResponse | null; sessionId: string | null }> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    ...authHeaders,
  };
  if (sessionId) {
    headers["Mcp-Session-Id"] = sessionId;
  }

  const res = await fetchImpl(url, {
    method: "POST",
    redirect: "error",
    headers,
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (res.status === 401 || res.status === 403) {
    throw new UpstreamAuthError(
      `Upstream MCP rejected credentials (HTTP ${res.status}). Reconnect or update credentials.`,
      res.status,
      res.headers.get("WWW-Authenticate"),
    );
  }

  const returnedSessionId = res.headers.get("Mcp-Session-Id") || sessionId || null;

  if (res.status === 202 || res.status === 204) {
    return { response: null, sessionId: returnedSessionId };
  }

  if (!res.ok) {
    const snippet = (await res.text()).slice(0, 200);
    throw new UpstreamRpcError(
      `Upstream HTTP ${res.status}${snippet ? `: ${snippet}` : ""}`,
    );
  }

  if (payload.id === undefined || payload.id === null) {
    return { response: null, sessionId: returnedSessionId };
  }

  const rpc = await parseMcpResponse(res, payload.id as string | number);
  if (rpc.error) {
    throw new UpstreamRpcError(
      rpc.error.message || "Upstream JSON-RPC error",
      rpc.error.code ?? -32000,
    );
  }
  return { response: rpc, sessionId: returnedSessionId };
}

/**
 * Refreshes an expired upstream OAuth 2.1 access token using its stored refresh_token.
 */
export async function refreshUpstreamOAuthToken(
  db: D1DatabaseLike,
  server: UpstreamServerRecord,
  creds: UpstreamCredentials,
  encryptionKey: string | undefined,
  { allowLocalhost = false, fetchImpl = fetch } = {},
): Promise<UpstreamCredentials | null> {
  if (
    server.authType !== "oauth" ||
    !creds.oauthRefreshToken ||
    !server.oauthMeta.tokenEndpoint ||
    !server.oauthMeta.clientId
  ) {
    return null;
  }
  const checked = validateUpstreamUrl(server.oauthMeta.tokenEndpoint, {
    allowLocalhost,
  });
  if (!checked.ok) return null;

  const form = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: creds.oauthRefreshToken,
    client_id: server.oauthMeta.clientId,
  });
  const headers: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  };
  if (creds.oauthClientSecret) {
    if (server.oauthMeta.authMethod === "client_secret_basic") {
      headers.Authorization = `Basic ${btoa(
        `${encodeURIComponent(server.oauthMeta.clientId)}:${encodeURIComponent(creds.oauthClientSecret)}`,
      )}`;
    } else {
      form.set("client_secret", creds.oauthClientSecret);
    }
  }

  const res = await fetchImpl(checked.url.toString(), {
    method: "POST",
    redirect: "error",
    headers,
    body: form.toString(),
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
  });
  if (!res.ok) return null;

  const data = (await res.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
  };
  if (!data.access_token) return null;

  const now = Date.now();
  const nextCreds: UpstreamCredentials = {
    ...creds,
    oauthAccessToken: data.access_token,
    oauthRefreshToken: data.refresh_token || creds.oauthRefreshToken,
  };
  const nextMeta: UpstreamOAuthMeta = {
    ...server.oauthMeta,
    scope: data.scope ?? server.oauthMeta.scope,
    tokenExpiresAt: data.expires_in ? now + data.expires_in * 1000 : null,
    hasRefreshToken: Boolean(nextCreds.oauthRefreshToken),
  };

  await saveUpstreamOAuthTokens(db, server.userId, server.id, {
    credentials: nextCreds,
    oauthMeta: nextMeta,
    encryptionKey,
  });
  server.oauthMeta = nextMeta;
  return nextCreds;
}

async function withUpstreamAuth<T>(
  db: D1DatabaseLike,
  server: UpstreamServerRecord,
  encryptionKey: string | undefined,
  fn: (authHeaders: Record<string, string>) => Promise<T>,
  { allowLocalhost = false, fetchImpl = fetch } = {},
): Promise<T> {
  let creds = await decryptServerCredentials(server, encryptionKey);

  // Proactively refresh if OAuth token is near expiry
  if (
    server.authType === "oauth" &&
    creds.oauthRefreshToken &&
    server.oauthMeta.tokenExpiresAt &&
    server.oauthMeta.tokenExpiresAt <= Date.now() + TOKEN_REFRESH_SKEW_MS
  ) {
    const refreshed = await refreshUpstreamOAuthToken(
      db,
      server,
      creds,
      encryptionKey,
      { allowLocalhost, fetchImpl },
    );
    if (refreshed) creds = refreshed;
  }

  try {
    return await fn(buildAuthHeaders(server, creds));
  } catch (error) {
    if (
      error instanceof UpstreamAuthError &&
      error.status === 401 &&
      server.authType === "oauth" &&
      creds.oauthRefreshToken
    ) {
      const refreshed = await refreshUpstreamOAuthToken(
        db,
        server,
        creds,
        encryptionKey,
        { allowLocalhost, fetchImpl },
      );
      if (refreshed) {
        return fn(buildAuthHeaders(server, refreshed));
      }
    }
    throw error;
  }
}

/**
 * Runs initialize + tools/list against an upstream MCP server and caches the result in D1.
 */
export async function syncUpstreamServer(
  db: D1DatabaseLike,
  server: UpstreamServerRecord,
  encryptionKey: string | undefined,
  {
    timeoutMs = UPSTREAM_TIMEOUT_MS,
    allowLocalhost = false,
    fetchImpl = fetch,
  } = {},
): Promise<{
  ok: boolean;
  tools: McpTool[];
  instructions: string;
  capabilities: UpstreamCapabilities;
  error: string | null;
}> {
  try {
    const result = await withUpstreamAuth(
      db,
      server,
      encryptionKey,
      async (authHeaders) => {
        const initRes = await postJsonRpc(
          server.url,
          authHeaders,
          {
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: {
              protocolVersion: MCP_PROTOCOL_VERSION,
              capabilities: {},
              clientInfo: { name: "mcp-gateway", version: "1.0.0" },
            },
          },
          { timeoutMs, fetchImpl },
        );

        const initResult = (initRes.response?.result ?? {}) as {
          instructions?: string;
          capabilities?: {
            tools?: unknown;
            prompts?: unknown;
            resources?: unknown;
          };
        };

        const sessionId = initRes.sessionId;
        if (sessionId) {
          // Best-effort initialized notification for stateful MCP servers
          await postJsonRpc(
            server.url,
            authHeaders,
            { jsonrpc: "2.0", method: "notifications/initialized" },
            { sessionId, timeoutMs, fetchImpl },
          ).catch(() => {});
        }

        const toolsRes = await postJsonRpc(
          server.url,
          authHeaders,
          { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
          { sessionId, timeoutMs, fetchImpl },
        );

        const toolsPayload = (toolsRes.response?.result ?? {}) as {
          tools?: McpTool[];
        };
        const tools = Array.isArray(toolsPayload.tools)
          ? toolsPayload.tools.filter(
              (t): t is McpTool => Boolean(t && typeof t.name === "string"),
            )
          : [];

        const capabilities: UpstreamCapabilities = {
          tools: true,
          prompts: Boolean(initResult.capabilities?.prompts),
          resources: Boolean(initResult.capabilities?.resources),
          requiresSession: Boolean(sessionId),
        };

        return {
          tools,
          instructions:
            typeof initResult.instructions === "string"
              ? initResult.instructions
              : "",
          capabilities,
        };
      },
      { allowLocalhost, fetchImpl },
    );

    await saveUpstreamSyncResult(db, server.userId, server.id, {
      status: "connected",
      error: null,
      tools: result.tools,
      instructions: result.instructions,
      capabilities: result.capabilities,
    });

    return { ok: true, ...result, error: null };
  } catch (error) {
    const isAuth = error instanceof UpstreamAuthError;
    const message =
      error instanceof Error ? error.message : "Failed to reach upstream MCP.";
    await saveUpstreamSyncResult(db, server.userId, server.id, {
      status: isAuth ? "needs_auth" : "error",
      error: message,
    });
    return {
      ok: false,
      tools: server.cachedTools,
      instructions: server.cachedInstructions,
      capabilities: server.cachedCapabilities,
      error: message,
    };
  }
}

/**
 * Calls a JSON-RPC method (tools/call, prompts/list, prompts/get, resources/list, resources/read)
 * on an upstream MCP server, handling stateful sessions and automatic OAuth refresh.
 */
export async function callUpstreamMethod(
  db: D1DatabaseLike,
  server: UpstreamServerRecord,
  encryptionKey: string | undefined,
  method: string,
  params: Record<string, unknown>,
  {
    timeoutMs = UPSTREAM_TIMEOUT_MS,
    allowLocalhost = false,
    fetchImpl = fetch,
  } = {},
): Promise<unknown> {
  return withUpstreamAuth(
    db,
    server,
    encryptionKey,
    async (authHeaders) => {
      let sessionId: string | null = null;
      const runWithInit = async () => {
        const initRes = await postJsonRpc(
          server.url,
          authHeaders,
          {
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: {
              protocolVersion: MCP_PROTOCOL_VERSION,
              capabilities: {},
              clientInfo: { name: "mcp-gateway", version: "1.0.0" },
            },
          },
          { timeoutMs, fetchImpl },
        );
        sessionId = initRes.sessionId;
        if (sessionId) {
          await postJsonRpc(
            server.url,
            authHeaders,
            { jsonrpc: "2.0", method: "notifications/initialized" },
            { sessionId, timeoutMs, fetchImpl },
          ).catch(() => {});
        }
        const res = await postJsonRpc(
          server.url,
          authHeaders,
          { jsonrpc: "2.0", id: 2, method, params },
          { sessionId, timeoutMs, fetchImpl },
        );
        return res.response?.result;
      };

      if (server.cachedCapabilities.requiresSession) {
        return runWithInit();
      }

      try {
        const res = await postJsonRpc(
          server.url,
          authHeaders,
          { jsonrpc: "2.0", id: 1, method, params },
          { timeoutMs, fetchImpl },
        );
        return res.response?.result;
      } catch (err) {
        // Fallback: if upstream requires an initialize handshake / session ID
        if (
          err instanceof UpstreamRpcError &&
          /session|initialize/i.test(err.message)
        ) {
          return runWithInit();
        }
        throw err;
      }
    },
    { allowLocalhost, fetchImpl },
  );
}

// =============================================================================
// Upstream OAuth 2.1 Discovery, Dynamic Client Registration & Authorization
// =============================================================================

interface DiscoveredOAuth {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint?: string;
  scopesSupported?: string[];
  authMethodsSupported?: string[];
}

function parseResourceMetadataFromHeader(header: string | null): string | null {
  if (!header) return null;
  const match = header.match(/resource_metadata="([^"]+)"/i);
  return match ? match[1] : null;
}

async function fetchJsonSafe(
  url: string,
  allowLocalhost: boolean,
  blockedOrigins: string[],
  fetchImpl: typeof fetch,
): Promise<Record<string, unknown> | null> {
  const checked = validateUpstreamUrl(url, { allowLocalhost, blockedOrigins });
  if (!checked.ok) return null;
  try {
    const res = await fetchImpl(checked.url.toString(), {
      redirect: "error",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    if (!res.ok) return null;
    const raw = await readTextCapped(res, 256 * 1024);
    const json = JSON.parse(raw) as unknown;
    return json && typeof json === "object" && !Array.isArray(json)
      ? (json as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export async function discoverUpstreamOAuth(
  serverUrl: string,
  {
    allowLocalhost = false,
    blockedOrigins = [],
    fetchImpl = fetch,
  }: {
    allowLocalhost?: boolean;
    blockedOrigins?: string[];
    fetchImpl?: typeof fetch;
  } = {},
): Promise<DiscoveredOAuth> {
  const parsed = new URL(serverUrl);
  const origin = parsed.origin;
  const path = parsed.pathname.replace(/\/+$/, "");

  // 1. Check Protected Resource Metadata (RFC 9728)
  const prmCandidates = [
    `${origin}/.well-known/oauth-protected-resource${path}`,
    `${origin}/.well-known/oauth-protected-resource`,
  ];

  // Also probe MCP endpoint with GET to see if WWW-Authenticate provides resource_metadata
  try {
    const probe = await fetchImpl(serverUrl, {
      method: "GET",
      redirect: "error",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(6000),
    });
    const fromHeader = parseResourceMetadataFromHeader(
      probe.headers.get("WWW-Authenticate"),
    );
    if (fromHeader) prmCandidates.unshift(fromHeader);
  } catch {
    // ignore probe errors
  }

  let authServerOrigin = origin;
  for (const candidate of prmCandidates) {
    const prm = await fetchJsonSafe(
      candidate,
      allowLocalhost,
      blockedOrigins,
      fetchImpl,
    );
    if (
      prm &&
      Array.isArray(prm.authorization_servers) &&
      typeof prm.authorization_servers[0] === "string"
    ) {
      authServerOrigin = prm.authorization_servers[0].replace(/\/+$/, "");
      break;
    }
  }

  // 2. Fetch Authorization Server Metadata (RFC 8414 / OIDC fallback)
  const asCandidates = [
    `${authServerOrigin}/.well-known/oauth-authorization-server`,
    `${authServerOrigin}/.well-known/openid-configuration`,
  ];
  let meta: Record<string, unknown> | null = null;
  for (const candidate of asCandidates) {
    meta = await fetchJsonSafe(
      candidate,
      allowLocalhost,
      blockedOrigins,
      fetchImpl,
    );
    if (
      meta &&
      typeof meta.authorization_endpoint === "string" &&
      typeof meta.token_endpoint === "string"
    ) {
      break;
    }
  }

  if (
    !meta ||
    typeof meta.authorization_endpoint !== "string" ||
    typeof meta.token_endpoint !== "string"
  ) {
    throw new Error(
      "This MCP server does not advertise OAuth 2.1 metadata (/.well-known/oauth-authorization-server). Use Bearer Token or Custom Headers instead.",
    );
  }

  const authCheck = validateUpstreamUrl(meta.authorization_endpoint, {
    allowLocalhost,
    blockedOrigins,
  });
  const tokenCheck = validateUpstreamUrl(meta.token_endpoint, {
    allowLocalhost,
    blockedOrigins,
  });
  if (!authCheck.ok || !tokenCheck.ok) {
    throw new Error("Upstream OAuth endpoints failed URL security validation.");
  }

  return {
    issuer:
      typeof meta.issuer === "string" ? meta.issuer : authServerOrigin,
    authorizationEndpoint: authCheck.url.toString(),
    tokenEndpoint: tokenCheck.url.toString(),
    registrationEndpoint:
      typeof meta.registration_endpoint === "string"
        ? meta.registration_endpoint
        : undefined,
    scopesSupported: Array.isArray(meta.scopes_supported)
      ? meta.scopes_supported.filter((s): s is string => typeof s === "string")
      : undefined,
    authMethodsSupported: Array.isArray(meta.token_endpoint_auth_methods_supported)
      ? meta.token_endpoint_auth_methods_supported.filter(
          (s): s is string => typeof s === "string",
        )
      : undefined,
  };
}

export async function startUpstreamOAuthFlow(
  db: D1DatabaseLike,
  server: UpstreamServerRecord,
  gatewayOrigin: string,
  encryptionKey: string | undefined,
  {
    allowLocalhost = false,
    blockedOrigins = [gatewayOrigin],
    fetchImpl = fetch,
  }: {
    allowLocalhost?: boolean;
    blockedOrigins?: string[];
    fetchImpl?: typeof fetch;
  } = {},
): Promise<{ authorizeUrl: string }> {
  const discovered = await discoverUpstreamOAuth(server.url, {
    allowLocalhost,
    blockedOrigins,
    fetchImpl,
  });
  const redirectUri = `${gatewayOrigin}/api/servers/oauth/callback`;
  const existingCreds = await decryptServerCredentials(server, encryptionKey);

  let clientId = server.oauthMeta.clientId || "";
  let clientSecret = existingCreds.oauthClientSecret || "";
  let authMethod = server.oauthMeta.authMethod || "none";

  // Perform Dynamic Client Registration (RFC 7591) if we don't have a client_id yet
  if (!clientId) {
    if (!discovered.registrationEndpoint) {
      throw new Error(
        "Upstream OAuth server does not support Dynamic Client Registration. Provide a Client ID in server settings first.",
      );
    }
    const regCheck = validateUpstreamUrl(discovered.registrationEndpoint, {
      allowLocalhost,
      blockedOrigins,
    });
    if (!regCheck.ok) {
      throw new Error("Upstream registration endpoint failed URL validation.");
    }
    const preferredAuth =
      !discovered.authMethodsSupported ||
      discovered.authMethodsSupported.includes("none")
        ? "none"
        : discovered.authMethodsSupported.includes("client_secret_post")
          ? "client_secret_post"
          : discovered.authMethodsSupported[0] || "none";

    const regRes = await fetchImpl(regCheck.url.toString(), {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        client_name: "MCP Gateway (mcpgw.n25tech.com)",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: preferredAuth,
      }),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    if (!regRes.ok) {
      const txt = (await regRes.text()).slice(0, 200);
      throw new Error(
        `Dynamic client registration failed (HTTP ${regRes.status}): ${txt}`,
      );
    }
    const regData = (await regRes.json()) as {
      client_id?: string;
      client_secret?: string;
      token_endpoint_auth_method?: string;
    };
    if (!regData.client_id) {
      throw new Error("Upstream registration response did not include client_id.");
    }
    clientId = regData.client_id;
    clientSecret = regData.client_secret || "";
    authMethod = regData.token_endpoint_auth_method || preferredAuth;
  }

  // Persist discovered metadata immediately
  const updatedMeta: UpstreamOAuthMeta = {
    ...server.oauthMeta,
    issuer: discovered.issuer,
    authorizationEndpoint: discovered.authorizationEndpoint,
    tokenEndpoint: discovered.tokenEndpoint,
    registrationEndpoint: discovered.registrationEndpoint,
    clientId,
    authMethod,
  };
  await db
    .prepare(
      "UPDATE upstream_servers SET oauth_meta_json = ?, updated_at = ? WHERE id = ? AND user_id = ?",
    )
    .bind(JSON.stringify(updatedMeta), Date.now(), server.id, server.userId)
    .run();

  // Generate PKCE S256 verifier & state
  const state = randomSecret("upst_", 24);
  const codeVerifier = randomSecret("", 48);
  const codeChallenge = await sha256Base64Url(codeVerifier);
  const now = Date.now();

  await db
    .prepare("DELETE FROM upstream_oauth_states WHERE expires_at <= ?")
    .bind(now)
    .run();
  await db
    .prepare(
      `INSERT INTO upstream_oauth_states (
        state_hash, user_id, server_id, code_verifier_enc, token_endpoint,
        client_id, client_secret_enc, auth_method, resource, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      await sha256Hex(state),
      server.userId,
      server.id,
      await encryptJson(codeVerifier, encryptionKey || ""),
      discovered.tokenEndpoint,
      clientId,
      clientSecret ? await encryptJson(clientSecret, encryptionKey || "") : null,
      authMethod,
      server.url,
      now + OAUTH_STATE_TTL_MS,
    )
    .run();

  const authUrl = new URL(discovered.authorizationEndpoint);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("resource", server.url);
  if (discovered.scopesSupported?.length) {
    authUrl.searchParams.set("scope", discovered.scopesSupported.join(" "));
  }

  return { authorizeUrl: authUrl.toString() };
}

export async function completeUpstreamOAuthCallback(
  db: D1DatabaseLike,
  userId: string,
  {
    code,
    state,
    gatewayOrigin,
    encryptionKey,
    allowLocalhost = false,
    fetchImpl = fetch,
  }: {
    code: string;
    state: string;
    gatewayOrigin: string;
    encryptionKey: string | undefined;
    allowLocalhost?: boolean;
    fetchImpl?: typeof fetch;
  },
): Promise<{ serverId: string; serverName: string }> {
  const stateHash = await sha256Hex(state);
  const row = await db
    .prepare(
      `SELECT user_id, server_id, code_verifier_enc, token_endpoint, client_id, client_secret_enc, auth_method, resource, expires_at
       FROM upstream_oauth_states WHERE state_hash = ?`,
    )
    .bind(stateHash)
    .first<{
      user_id: string;
      server_id: string;
      code_verifier_enc: string;
      token_endpoint: string;
      client_id: string;
      client_secret_enc: string | null;
      auth_method: string;
      resource: string;
      expires_at: number;
    }>();

  if (!row) {
    throw new Error("OAuth state is invalid or has already been used.");
  }
  await db
    .prepare("DELETE FROM upstream_oauth_states WHERE state_hash = ?")
    .bind(stateHash)
    .run();

  if (row.user_id !== userId) {
    throw new Error("OAuth state belongs to a different signed-in user.");
  }
  if (row.expires_at <= Date.now()) {
    throw new Error("OAuth authorization session expired. Please try again.");
  }

  const codeVerifier = await decryptJson<string>(
    row.code_verifier_enc,
    encryptionKey || "",
  );
  const clientSecret = row.client_secret_enc
    ? await decryptJson<string>(row.client_secret_enc, encryptionKey || "")
    : undefined;

  const redirectUri = `${gatewayOrigin}/api/servers/oauth/callback`;
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
    client_id: row.client_id,
    resource: row.resource,
  });

  const headers: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  };
  if (clientSecret) {
    if (row.auth_method === "client_secret_basic") {
      headers.Authorization = `Basic ${btoa(
        `${encodeURIComponent(row.client_id)}:${encodeURIComponent(clientSecret)}`,
      )}`;
    } else {
      form.set("client_secret", clientSecret);
    }
  }

  const tokenRes = await fetchImpl(row.token_endpoint, {
    method: "POST",
    redirect: "error",
    headers,
    body: form.toString(),
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
  });
  if (!tokenRes.ok) {
    const errText = (await tokenRes.text()).slice(0, 200);
    throw new Error(
      `Upstream token exchange failed (HTTP ${tokenRes.status}): ${errText}`,
    );
  }
  const tokenData = (await tokenRes.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
  };
  if (!tokenData.access_token) {
    throw new Error("Upstream OAuth token response did not contain access_token.");
  }

  const serverRow = await db
    .prepare("SELECT * FROM upstream_servers WHERE id = ? AND user_id = ?")
    .bind(row.server_id, userId)
    .first<{ id: string; name: string; oauth_meta_json: string | null }>();
  if (!serverRow) {
    throw new Error("Upstream server no longer exists.");
  }

  const existingMeta = serverRow.oauth_meta_json
    ? (JSON.parse(serverRow.oauth_meta_json) as UpstreamOAuthMeta)
    : {};
  const now = Date.now();
  const nextCreds: UpstreamCredentials = {
    oauthAccessToken: tokenData.access_token,
    oauthRefreshToken: tokenData.refresh_token,
    oauthClientSecret: clientSecret,
  };
  const nextMeta: UpstreamOAuthMeta = {
    ...existingMeta,
    tokenEndpoint: row.token_endpoint,
    clientId: row.client_id,
    authMethod: row.auth_method,
    scope: tokenData.scope,
    tokenExpiresAt: tokenData.expires_in
      ? now + tokenData.expires_in * 1000
      : null,
    connectedAt: now,
    hasRefreshToken: Boolean(tokenData.refresh_token),
  };

  await saveUpstreamOAuthTokens(db, userId, row.server_id, {
    credentials: nextCreds,
    oauthMeta: nextMeta,
    encryptionKey,
  });

  // Immediately discover tools on the newly connected upstream server
  const full = await getUpstreamServerById(db, userId, row.server_id);
  if (full) {
    await syncUpstreamServer(db, full, encryptionKey, {
      allowLocalhost,
      fetchImpl,
    });
  }

  return { serverId: serverRow.id, serverName: serverRow.name };
}

import { describe, expect, it } from "vitest";
import { app } from "../src/worker/index";
import { createSessionForUser, SESSION_COOKIE_NAME } from "../src/worker/auth";
import {
  decryptJson,
  encryptJson,
  sha256Base64Url,
} from "../src/worker/lib/crypto";
import {
  handleMcpPost,
  qualifyToolName,
} from "../src/worker/lib/mcp-gateway";
import { createToken } from "../src/worker/lib/tokens";
import {
  completeUpstreamOAuthCallback,
  startUpstreamOAuthFlow,
  syncUpstreamServer,
} from "../src/worker/lib/upstream-client";
import {
  getUpstreamServerBySlug,
  listUpstreamServers,
  updateUpstreamServer,
} from "../src/worker/lib/upstream-store";
import { validateUpstreamUrl } from "../src/worker/lib/url-safety";
import type { Env } from "../src/worker/types";
import { createTestD1 } from "./helpers/d1-sqlite";

const TEST_ENC_KEY = "test-encryption-key-for-unit-tests-only-32bytes";

async function setupUserAndSession(db: ReturnType<typeof createTestD1>) {
  const env: Env = {
    DB: db,
    ENCRYPTION_KEY: TEST_ENC_KEY,
    GOOGLE_CLIENT_ID: "test-gid",
    GOOGLE_CLIENT_SECRET: "test-gsecret",
    APP_HOST: "mcpgw.n25tech.com",
  };
  const { token: sessionToken } = await createSessionForUser(env, {
    id: "google:user-1",
    email: "alice@n25tech.com",
    name: "Alice",
  });
  return {
    env,
    userId: "google:user-1",
    cookie: `${SESSION_COOKIE_NAME}=${sessionToken}`,
  };
}

describe("crypto & SSRF validation", () => {
  it("encrypts and decrypts JSON payloads with AES-256-GCM", async () => {
    const payload = { bearerToken: "mnt_super_secret", headers: { "X-Api": "1" } };
    const enc = await encryptJson(payload, TEST_ENC_KEY);
    expect(enc.startsWith("v1.")).toBe(true);
    expect(enc).not.toContain("mnt_super_secret");
    const dec = await decryptJson<typeof payload>(enc, TEST_ENC_KEY);
    expect(dec).toEqual(payload);
  });

  it("blocks private/internal/self URLs and allows valid https MCP URLs", () => {
    expect(
      validateUpstreamUrl("https://minuet.n25tech.com/api/mcp", {
        selfOrigin: "https://mcpgw.n25tech.com",
      }).ok,
    ).toBe(true);

    expect(
      validateUpstreamUrl("https://mcpgw.n25tech.com/api/mcp", {
        selfOrigin: "https://mcpgw.n25tech.com",
      }).ok,
    ).toBe(false);

    expect(validateUpstreamUrl("http://169.254.169.254/latest").ok).toBe(false);
    expect(validateUpstreamUrl("https://127.0.0.1/api/mcp").ok).toBe(false);
    expect(validateUpstreamUrl("https://192.168.1.5/api/mcp").ok).toBe(false);
    expect(validateUpstreamUrl("http://example.com/api/mcp").ok).toBe(false);
  });

  it("qualifies tool names safely within 64 chars", () => {
    expect(qualifyToolName("minuet", "get_context")).toBe("minuet__get_context");
    const longTool = "a".repeat(80);
    const qualified = qualifyToolName("myserver", longTool);
    expect(qualified.length).toBeLessThanOrEqual(64);
    expect(qualified.startsWith("myserver__")).toBe(true);
    // Deterministic across calls
    expect(qualifyToolName("myserver", longTool)).toBe(qualified);
  });
});

describe("default server seeding & CRUD API", () => {
  it("auto-seeds Minuet and Tonik enabled by default on first fetch", async () => {
    const db = createTestD1();
    const { env, cookie } = await setupUserAndSession(db);

    const res = await app.request(
      "https://mcpgw.n25tech.com/api/servers",
      { headers: { Cookie: cookie } },
      env,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      servers: Array<{ slug: string; url: string; enabled: boolean; isDefault: boolean }>;
    };
    expect(body.servers.map((s) => s.slug)).toEqual(["minuet", "tonik"]);
    expect(body.servers[0]).toMatchObject({
      slug: "minuet",
      url: "https://minuet.n25tech.com/api/mcp",
      enabled: true,
      isDefault: true,
    });
    expect(body.servers[1]).toMatchObject({
      slug: "tonik",
      url: "https://tonik.n25tech.com/api/mcp",
      enabled: true,
      isDefault: true,
    });
  });

  it("creates, updates, masks credentials, and deletes custom MCP servers", async () => {
    const db = createTestD1();
    const { env, cookie } = await setupUserAndSession(db);

    const createRes = await app.request(
      "https://mcpgw.n25tech.com/api/servers",
      {
        method: "POST",
        headers: {
          Cookie: cookie,
          Origin: "https://mcpgw.n25tech.com",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          name: "Custom Docs",
          slug: "docs",
          url: "https://docs.example.com/mcp",
          authType: "bearer",
          bearerToken: "secret_token_9876",
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      server: { id: string; slug: string; hasCredentials: boolean; credentialHint: string };
    };
    expect(created.server.hasCredentials).toBe(true);
    expect(created.server.credentialHint).toBe("Bearer ••••9876");
    expect(JSON.stringify(created)).not.toContain("secret_token_9876");

    const delRes = await app.request(
      `https://mcpgw.n25tech.com/api/servers/${created.server.id}`,
      {
        method: "DELETE",
        headers: { Cookie: cookie, Origin: "https://mcpgw.n25tech.com" },
      },
      env,
    );
    expect(delRes.status).toBe(200);
  });
});

describe("Gateway MCP aggregation (/api/mcp)", () => {
  it("aggregates Minuet (JSON) and Tonik (SSE), namespaces colliding tools, enforces read-only scope, and routes tools/call", async () => {
    const db = createTestD1();
    const { userId } = await setupUserAndSession(db);
    await listUpstreamServers(db, userId);

    const minuet = (await getUpstreamServerBySlug(db, userId, "minuet"))!;
    const tonik = (await getUpstreamServerBySlug(db, userId, "tonik"))!;

    await updateUpstreamServer(
      db,
      userId,
      minuet.id,
      { authType: "bearer", credentials: { bearerToken: "mnt_test_1" } },
      TEST_ENC_KEY,
    );
    await updateUpstreamServer(
      db,
      userId,
      tonik.id,
      { authType: "bearer", credentials: { bearerToken: "tnk_test_2" } },
      TEST_ENC_KEY,
    );

    const receivedCalls: Array<{ url: string; auth: string | null; method: string; tool?: string }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      const body = JSON.parse(String(init?.body || "{}")) as {
        id?: number;
        method: string;
        params?: { name?: string; arguments?: Record<string, unknown> };
      };
      receivedCalls.push({
        url,
        auth: headers.get("Authorization"),
        method: body.method,
        tool: body.params?.name,
      });

      if (url.startsWith("https://minuet.n25tech.com")) {
        if (body.method === "initialize") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              protocolVersion: "2025-11-25",
              capabilities: { tools: {} },
              instructions: "Minuet notes & calendar instructions.",
            },
          });
        }
        if (body.method === "tools/list") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              tools: [
                {
                  name: "get_context",
                  description: "Get Minuet context",
                  inputSchema: { type: "object" },
                  annotations: { readOnlyHint: true },
                },
                {
                  name: "create_note",
                  description: "Create a note",
                  inputSchema: { type: "object" },
                  annotations: { readOnlyHint: false },
                },
              ],
            },
          });
        }
        if (body.method === "tools/call") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              content: [{ type: "text", text: `minuet:${body.params?.name}` }],
              isError: false,
            },
          });
        }
      }

      if (url.startsWith("https://tonik.n25tech.com")) {
        // Test text/event-stream (SSE) Streamable HTTP response parsing!
        const sse = (payload: unknown) =>
          new Response(`event: message\ndata: ${JSON.stringify(payload)}\n\n`, {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          });

        if (body.method === "initialize") {
          return sse({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              protocolVersion: "2025-11-25",
              capabilities: { tools: {} },
              instructions: "Tonik guitar & harmonica instructions.",
            },
          });
        }
        if (body.method === "tools/list") {
          return sse({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              tools: [
                {
                  name: "get_context",
                  description: "Get Tonik context",
                  inputSchema: { type: "object" },
                  annotations: { readOnlyHint: true },
                },
              ],
            },
          });
        }
        if (body.method === "tools/call") {
          return sse({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              content: [{ type: "text", text: `tonik:${body.params?.name}` }],
              isError: false,
            },
          });
        }
      }

      return new Response("Not Found", { status: 404 });
    };

    const fullToken = await createToken(db, userId, {
      name: "Claude Desktop",
      scopes: ["read", "write"],
      expiresInDays: 90,
    });
    const readOnlyToken = await createToken(db, userId, {
      name: "Read-Only Bot",
      scopes: ["read"],
      expiresInDays: 90,
    });

    const callGateway = (token: string, body: unknown) =>
      handleMcpPost(
        db,
        new Request("https://mcpgw.n25tech.com/api/mcp", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
        }),
        { encryptionKey: TEST_ENC_KEY, fetchImpl: mockFetch },
      );

    // 1. tools/list with full token sees colliding get_context namespaced cleanly + create_note
    const listRes = await callGateway(fullToken.token, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      result: { tools: Array<{ name: string; description: string }> };
    };
    const names = listJson.result.tools.map((t) => t.name);
    expect(names).toEqual([
      "gateway__list_servers",
      "minuet__get_context",
      "minuet__create_note",
      "tonik__get_context",
    ]);

    // 2. tools/list with read-only token hides minuet__create_note
    const roListRes = await callGateway(readOnlyToken.token, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    const roListJson = (await roListRes.json()) as {
      result: { tools: Array<{ name: string }> };
    };
    expect(roListJson.result.tools.map((t) => t.name)).toEqual([
      "gateway__list_servers",
      "minuet__get_context",
      "tonik__get_context",
    ]);

    // 3. tools/call routes minuet__create_note to Minuet with Bearer mnt_test_1
    const callMinuet = await callGateway(fullToken.token, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "minuet__create_note", arguments: { title: "Hi" } },
    });
    const callMinuetJson = (await callMinuet.json()) as {
      result: { content: Array<{ text: string }>; isError: boolean };
    };
    expect(callMinuetJson.result.isError).toBe(false);
    expect(callMinuetJson.result.content[0].text).toBe("minuet:create_note");

    // 4. Read-only token is blocked from calling minuet__create_note
    const blockedCall = await callGateway(readOnlyToken.token, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "minuet__create_note", arguments: {} },
    });
    const blockedJson = (await blockedCall.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(blockedJson.result.isError).toBe(true);
    expect(blockedJson.result.content[0].text).toMatch(/read-only/i);

    // 5. tools/call routes tonik__get_context to Tonik (SSE) with Bearer tnk_test_2
    const callTonik = await callGateway(fullToken.token, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "tonik__get_context", arguments: {} },
    });
    const callTonikJson = (await callTonik.json()) as {
      result: { content: Array<{ text: string }>; isError: boolean };
    };
    expect(callTonikJson.result.content[0].text).toBe("tonik:get_context");

    // Verify auth headers sent upstream
    expect(
      receivedCalls.some(
        (c) =>
          c.url === "https://minuet.n25tech.com/api/mcp" &&
          c.auth === "Bearer mnt_test_1" &&
          c.tool === "create_note",
      ),
    ).toBe(true);
    expect(
      receivedCalls.some(
        (c) =>
          c.url === "https://tonik.n25tech.com/api/mcp" &&
          c.auth === "Bearer tnk_test_2" &&
          c.tool === "get_context",
      ),
    ).toBe(true);
  });
});

describe("Gateway OAuth 2.1 server & Upstream OAuth 2.1 client", () => {
  it("completes Gateway DCR + PKCE authorization_code + refresh_token rotation", async () => {
    const db = createTestD1();
    const { env, cookie } = await setupUserAndSession(db);

    // 1. Discovery
    const prmRes = await app.request(
      "https://mcpgw.n25tech.com/.well-known/oauth-protected-resource",
      {},
      env,
    );
    expect(prmRes.status).toBe(200);
    expect(await prmRes.json()).toMatchObject({
      resource: "https://mcpgw.n25tech.com/api/mcp",
      authorization_servers: ["https://mcpgw.n25tech.com"],
    });

    // 2. Dynamic Client Registration
    const dcrRes = await app.request(
      "https://mcpgw.n25tech.com/api/oauth/register",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: "Claude Test",
          redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
          token_endpoint_auth_method: "none",
        }),
      },
      env,
    );
    expect(dcrRes.status).toBe(201);
    const client = (await dcrRes.json()) as { client_id: string };

    // 3. Authorize GET -> consent page with CSRF cookie
    const verifier = "v".repeat(48);
    const challenge = await sha256Base64Url(verifier);
    const authUrl = new URL("https://mcpgw.n25tech.com/api/oauth/authorize");
    authUrl.searchParams.set("client_id", client.client_id);
    authUrl.searchParams.set(
      "redirect_uri",
      "https://claude.ai/api/mcp/auth_callback",
    );
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    authUrl.searchParams.set("state", "xyz");

    const consentRes = await app.request(
      authUrl.toString(),
      { headers: { Cookie: cookie } },
      env,
    );
    expect(consentRes.status).toBe(200);
    const html = await consentRes.text();
    const csrfMatch = html.match(/name="csrf" value="([^"]+)"/);
    expect(csrfMatch).not.toBeNull();
    const csrfCookie = consentRes.headers.get("Set-Cookie")!.split(";")[0];

    // 4. Approve consent
    const form = new FormData();
    form.set("client_id", client.client_id);
    form.set("redirect_uri", "https://claude.ai/api/mcp/auth_callback");
    form.set("response_type", "code");
    form.set("code_challenge", challenge);
    form.set("code_challenge_method", "S256");
    form.set("state", "xyz");
    form.set("csrf", csrfMatch![1]);
    form.set("level", "write");
    form.set("decision", "allow");

    const approveRes = await app.request(
      "https://mcpgw.n25tech.com/api/oauth/authorize",
      {
        method: "POST",
        headers: {
          Cookie: `${cookie}; ${csrfCookie}`,
          Origin: "https://mcpgw.n25tech.com",
        },
        body: form,
      },
      env,
    );
    expect(approveRes.status).toBe(302);
    const redirectBack = new URL(approveRes.headers.get("Location")!);
    const code = redirectBack.searchParams.get("code")!;
    expect(code).toBeTruthy();

    // 5. Exchange authorization code
    const tokenRes = await app.request(
      "https://mcpgw.n25tech.com/api/oauth/token",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          code,
          redirect_uri: "https://claude.ai/api/mcp/auth_callback",
          code_verifier: verifier,
        }).toString(),
      },
      env,
    );
    expect(tokenRes.status).toBe(200);
    const tokens = (await tokenRes.json()) as {
      access_token: string;
      refresh_token: string;
    };
    expect(tokens.access_token.startsWith("mgw_")).toBe(true);
    expect(tokens.refresh_token.startsWith("mgwr_")).toBe(true);

    // 6. Refresh token rotates cleanly
    const refreshRes = await app.request(
      "https://mcpgw.n25tech.com/api/oauth/token",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: tokens.refresh_token,
        }).toString(),
      },
      env,
    );
    expect(refreshRes.status).toBe(200);
    const rotated = (await refreshRes.json()) as { access_token: string };
    expect(rotated.access_token).not.toBe(tokens.access_token);
  });

  it("discovers upstream OAuth 2.1, registers client via DCR, exchanges code, and syncs tools", async () => {
    const db = createTestD1();
    const { userId } = await setupUserAndSession(db);
    await listUpstreamServers(db, userId);
    const minuet = (await getUpstreamServerBySlug(db, userId, "minuet"))!;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/.well-known/oauth-protected-resource/api/mcp")) {
        return Response.json({
          resource: "https://minuet.n25tech.com/api/mcp",
          authorization_servers: ["https://minuet.n25tech.com"],
        });
      }
      if (url.endsWith("/.well-known/oauth-authorization-server")) {
        return Response.json({
          issuer: "https://minuet.n25tech.com",
          authorization_endpoint: "https://minuet.n25tech.com/api/oauth/authorize",
          token_endpoint: "https://minuet.n25tech.com/api/oauth/token",
          registration_endpoint: "https://minuet.n25tech.com/api/oauth/register",
          scopes_supported: ["read", "suggest", "manage"],
          token_endpoint_auth_methods_supported: ["none"],
        });
      }
      if (url.endsWith("/api/oauth/register")) {
        return Response.json(
          { client_id: "mntc_auto_123", token_endpoint_auth_method: "none" },
          { status: 201 },
        );
      }
      if (url.endsWith("/api/oauth/token")) {
        return Response.json({
          access_token: "mnt_oauth_access_1",
          refresh_token: "mntr_refresh_1",
          expires_in: 3600,
          scope: "read suggest manage",
        });
      }
      if (url === "https://minuet.n25tech.com/api/mcp" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { id: number; method: string };
        if (body.method === "initialize") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: { capabilities: { tools: {} }, instructions: "Minuet!" },
          });
        }
        return Response.json({
          jsonrpc: "2.0",
          id: body.id,
          result: {
            tools: [{ name: "list_notes", description: "List notes", annotations: { readOnlyHint: true } }],
          },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const { authorizeUrl } = await startUpstreamOAuthFlow(
      db,
      minuet,
      "https://mcpgw.n25tech.com",
      TEST_ENC_KEY,
      { fetchImpl: mockFetch },
    );
    const parsed = new URL(authorizeUrl);
    expect(parsed.origin).toBe("https://minuet.n25tech.com");
    expect(parsed.searchParams.get("client_id")).toBe("mntc_auto_123");
    const state = parsed.searchParams.get("state")!;
    expect(state).toBeTruthy();

    const completed = await completeUpstreamOAuthCallback(db, userId, {
      code: "mnta_code_1",
      state,
      gatewayOrigin: "https://mcpgw.n25tech.com",
      encryptionKey: TEST_ENC_KEY,
      fetchImpl: mockFetch,
    });
    expect(completed.serverName).toBe("Minuet");

    const updated = (await getUpstreamServerBySlug(db, userId, "minuet"))!;
    expect(updated.lastStatus).toBe("connected");
    expect(updated.cachedTools.map((t) => t.name)).toEqual(["list_notes"]);

    // Also verify syncUpstreamServer refreshes cleanly
    const synced = await syncUpstreamServer(db, updated, TEST_ENC_KEY, {
      fetchImpl: mockFetch,
    });
    expect(synced.ok).toBe(true);
    expect(synced.tools).toHaveLength(1);
  });
});

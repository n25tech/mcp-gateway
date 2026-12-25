import { beforeEach, describe, expect, it } from "vitest";
import { ACCESS_COOKIE_NAME } from "../src/worker/auth";
import { app } from "../src/worker/index";
import {
  bytesToBase64Url,
  decryptJson,
  encryptJson,
} from "../src/worker/lib/crypto";
import { clearJwksCache, verifyN25Jwt } from "../src/worker/lib/jwt-verify";
import {
  handleMcpPost,
  qualifyToolName,
} from "../src/worker/lib/mcp-gateway";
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
const AUTH_ISSUER = "https://auth.n25tech.com";

async function createTestAuthKeypair() {
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
  const jwks = {
    keys: [{ ...pubJwk, kid: "n25-test-1", alg: "ES256", use: "sig" }],
  };

  async function signJwt(
    claims: Record<string, unknown>,
    headerOverrides: Record<string, unknown> = {},
  ): Promise<string> {
    const header = {
      alg: "ES256",
      typ: "JWT",
      kid: "n25-test-1",
      ...headerOverrides,
    };
    const enc = (v: unknown) =>
      bytesToBase64Url(new TextEncoder().encode(JSON.stringify(v)));
    const input = `${enc(header)}.${enc(claims)}`;
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      kp.privateKey,
      new TextEncoder().encode(input),
    );
    return `${input}.${bytesToBase64Url(new Uint8Array(sig))}`;
  }

  return { jwks, signJwt };
}

beforeEach(() => {
  clearJwksCache();
});

describe("crypto, SSRF & ES256 JWT verification", () => {
  it("encrypts and decrypts JSON payloads with AES-256-GCM", async () => {
    const payload = { bearerToken: "mnt_super_secret", headers: { "X-Api": "1" } };
    const enc = await encryptJson(payload, TEST_ENC_KEY);
    expect(enc.startsWith("v1.")).toBe(true);
    expect(enc).not.toContain("mnt_super_secret");
    expect(await decryptJson<typeof payload>(enc, TEST_ENC_KEY)).toEqual(payload);
  });

  it("blocks private/internal/self/auth URLs, allows domains starting with fc/fd, and blocks IPv6 ULA", () => {
    expect(
      validateUpstreamUrl("https://minuet.n25tech.com/api/mcp", {
        selfOrigin: "https://mcpgw.n25tech.com",
      }).ok,
    ).toBe(true);
    // Legitimate domain starting with "fd" must NOT be falsely flagged as IPv6 ULA
    expect(validateUpstreamUrl("https://fd.io/api/mcp").ok).toBe(true);
    expect(validateUpstreamUrl("https://fcloud.example.com/mcp").ok).toBe(true);
    // Actual IPv6 ULA & link-local MUST be blocked
    expect(validateUpstreamUrl("https://[fd00::1]/api/mcp").ok).toBe(false);
    expect(validateUpstreamUrl("https://[fe80::1]/api/mcp").ok).toBe(false);
    // Self and auth issuer blocked
    expect(
      validateUpstreamUrl("https://mcpgw.n25tech.com/api/mcp", {
        selfOrigin: "https://mcpgw.n25tech.com",
        blockedOrigins: [AUTH_ISSUER],
      }).ok,
    ).toBe(false);
    expect(
      validateUpstreamUrl("https://auth.n25tech.com/oauth/token", {
        selfOrigin: "https://mcpgw.n25tech.com",
        blockedOrigins: [AUTH_ISSUER],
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
    expect(qualifyToolName("myserver", longTool)).toBe(qualified);
  });

  it("verifies ES256 JWTs via JWKS and rejects wrong aud, expired, or alg:none tokens", async () => {
    const { jwks, signJwt } = await createTestAuthKeypair();
    const fetchImpl: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === `${AUTH_ISSUER}/.well-known/jwks.json`) {
        return Response.json(jwks);
      }
      return new Response("Not Found", { status: 404 });
    };

    const now = Math.floor(Date.now() / 1000);
    const validJwt = await signJwt({
      iss: AUTH_ISSUER,
      sub: "google:u1",
      aud: "https://mcpgw.n25tech.com/api/mcp",
      email: "alice@n25tech.com",
      name: "Alice",
      scope: "read write",
      client_name: "Claude",
      iat: now,
      exp: now + 900,
    });
    const verified = await verifyN25Jwt(validJwt, {
      issuer: AUTH_ISSUER,
      expectedAudience: "https://mcpgw.n25tech.com/api/mcp",
      fetchImpl,
    });
    expect(verified).toMatchObject({
      userId: "google:u1",
      email: "alice@n25tech.com",
      scopes: ["read", "write"],
      clientName: "Claude",
    });

    // Reject wrong audience (prevents token replay across apps!)
    expect(
      await verifyN25Jwt(validJwt, {
        issuer: AUTH_ISSUER,
        expectedAudience: "https://tonik.n25tech.com/api/mcp",
        fetchImpl,
      }),
    ).toBeNull();

    // Reject expired JWT
    const expiredJwt = await signJwt({
      iss: AUTH_ISSUER,
      sub: "google:u1",
      aud: "https://mcpgw.n25tech.com/api/mcp",
      exp: now - 120,
    });
    expect(
      await verifyN25Jwt(expiredJwt, {
        issuer: AUTH_ISSUER,
        expectedAudience: "https://mcpgw.n25tech.com/api/mcp",
        fetchImpl,
      }),
    ).toBeNull();

    // Reject alg:none
    const algNoneJwt = await signJwt(
      {
        iss: AUTH_ISSUER,
        sub: "google:u1",
        aud: "https://mcpgw.n25tech.com/api/mcp",
        exp: now + 900,
      },
      { alg: "none" },
    );
    expect(
      await verifyN25Jwt(algNoneJwt, {
        issuer: AUTH_ISSUER,
        expectedAudience: "https://mcpgw.n25tech.com/api/mcp",
        fetchImpl,
      }),
    ).toBeNull();
  });
});

describe("RFC 9728 metadata, default server seeding & CRUD API", () => {
  it("delegates OAuth 2.1 authorization to auth.n25tech.com via /.well-known/oauth-protected-resource", async () => {
    const env: Env = {
      DB: createTestD1(),
      AUTH_ISSUER,
      ENCRYPTION_KEY: TEST_ENC_KEY,
    };
    const res = await app.request(
      "https://mcpgw.n25tech.com/.well-known/oauth-protected-resource",
      {},
      env,
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      resource: "https://mcpgw.n25tech.com/api/mcp",
      authorization_servers: [AUTH_ISSUER],
      scopes_supported: ["read", "write"],
      bearer_methods_supported: ["header"],
    });
  });

  it("auto-seeds Minuet and Tonik enabled by default and handles CRUD with masked credentials", async () => {
    const db = createTestD1();
    const { jwks, signJwt } = await createTestAuthKeypair();
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${AUTH_ISSUER}/.well-known/jwks.json`) {
        return Response.json(jwks);
      }
      return origFetch(input, init);
    }) as typeof fetch;

    try {
      const env: Env = {
        DB: db,
        AUTH_ISSUER,
        ENCRYPTION_KEY: TEST_ENC_KEY,
      };
      const now = Math.floor(Date.now() / 1000);
      const webJwt = await signJwt({
        iss: AUTH_ISSUER,
        sub: "google:user-1",
        aud: "https://mcpgw.n25tech.com",
        email: "alice@n25tech.com",
        name: "Alice",
        scope: "app",
        iat: now,
        exp: now + 1800,
      });
      const cookie = `${ACCESS_COOKIE_NAME}=${webJwt}`;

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
        server: { id: string; credentialHint: string };
      };
      expect(created.server.credentialHint).toBe("Bearer ••••9876");
      expect(JSON.stringify(created)).not.toContain("secret_token_9876");
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("Gateway MCP aggregation (/api/mcp) with ES256 JWT auth", () => {
  it("aggregates Minuet (JSON) and Tonik (SSE), enforces JWT read-only scope, and routes tools/call", async () => {
    const db = createTestD1();
    const { jwks, signJwt } = await createTestAuthKeypair();
    const userId = "google:user-1";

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

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${AUTH_ISSUER}/.well-known/jwks.json`) {
        return Response.json(jwks);
      }
      const body = JSON.parse(String(init?.body || "{}")) as {
        id?: number;
        method: string;
        params?: { name?: string };
      };

      if (url.startsWith("https://minuet.n25tech.com")) {
        if (body.method === "initialize") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: { capabilities: { tools: {} }, instructions: "Minuet!" },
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
                  annotations: { readOnlyHint: true },
                },
                {
                  name: "create_note",
                  description: "Create a note",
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
        const sse = (payload: unknown) =>
          new Response(`event: message\ndata: ${JSON.stringify(payload)}\n\n`, {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          });
        if (body.method === "initialize") {
          return sse({
            jsonrpc: "2.0",
            id: body.id,
            result: { capabilities: { tools: {} }, instructions: "Tonik!" },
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

    const now = Math.floor(Date.now() / 1000);
    const fullJwt = await signJwt({
      iss: AUTH_ISSUER,
      sub: userId,
      aud: "https://mcpgw.n25tech.com/api/mcp",
      email: "alice@n25tech.com",
      scope: "read write",
      client_name: "Claude Desktop",
      iat: now,
      exp: now + 900,
    });
    const readOnlyJwt = await signJwt({
      iss: AUTH_ISSUER,
      sub: userId,
      aud: "https://mcpgw.n25tech.com/api/mcp",
      email: "alice@n25tech.com",
      scope: "read",
      client_name: "Read Bot",
      iat: now,
      exp: now + 900,
    });

    const callGateway = (jwt: string, body: unknown) =>
      handleMcpPost(
        db,
        new Request("https://mcpgw.n25tech.com/api/mcp", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${jwt}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
        }),
        { authIssuer: AUTH_ISSUER, encryptionKey: TEST_ENC_KEY, fetchImpl: mockFetch },
      );

    // 1. Full scope lists colliding get_context tools namespaced + create_note
    const listRes = await callGateway(fullJwt, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const listJson = (await listRes.json()) as {
      result: { tools: Array<{ name: string }> };
    };
    expect(listJson.result.tools.map((t) => t.name)).toEqual([
      "gateway__list_servers",
      "minuet__get_context",
      "minuet__create_note",
      "tonik__get_context",
    ]);

    // 2. Read-only JWT hides write tool and rejects calling it
    const roListRes = await callGateway(readOnlyJwt, {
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

    const blocked = await callGateway(readOnlyJwt, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "minuet__create_note", arguments: {} },
    });
    const blockedJson = (await blocked.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    expect(blockedJson.result.isError).toBe(true);
    expect(blockedJson.result.content[0].text).toMatch(/read-only/i);

    // 3. Full JWT routes to Tonik SSE cleanly
    const callTonik = await callGateway(fullJwt, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "tonik__get_context", arguments: {} },
    });
    const callTonikJson = (await callTonik.json()) as {
      result: { content: Array<{ text: string }>; isError: boolean };
    };
    expect(callTonikJson.result.content[0].text).toBe("tonik:get_context");
  });

  it("discovers upstream OAuth 2.1, registers via DCR, exchanges code, and syncs tools", async () => {
    const db = createTestD1();
    const userId = "google:user-2";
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
    const state = new URL(authorizeUrl).searchParams.get("state")!;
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
    const synced = await syncUpstreamServer(db, updated, TEST_ENC_KEY, {
      fetchImpl: mockFetch,
    });
    expect(synced.ok).toBe(true);
    expect(synced.tools).toHaveLength(1);
  });

  it("enforces JWKS refresh cooldown, redirect:error, 2MB response cap, reserved header blocking, security headers, and fail-closed CSRF", async () => {
    const db = createTestD1();
    const { jwks, signJwt } = await createTestAuthKeypair();
    let jwksFetches = 0;

    const jwksFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === `${AUTH_ISSUER}/.well-known/jwks.json`) {
        jwksFetches++;
        return Response.json(jwks);
      }
      return new Response("Not Found", { status: 404 });
    };

    const now = Math.floor(Date.now() / 1000);
    // 1. Unknown-kid flood must NOT refetch JWKS repeatedly within cooldown window
    for (let i = 0; i < 5; i++) {
      const bogus = await signJwt(
        {
          iss: AUTH_ISSUER,
          sub: "google:u1",
          aud: "https://mcpgw.n25tech.com/api/mcp",
          exp: now + 600,
        },
        { kid: `unknown-${i}` },
      );
      expect(
        await verifyN25Jwt(bogus, {
          issuer: AUTH_ISSUER,
          expectedAudience: "https://mcpgw.n25tech.com/api/mcp",
          fetchImpl: jwksFetch,
        }),
      ).toBeNull();
    }
    expect(jwksFetches).toBe(1);

    // 2. Upstream fetch uses redirect: "error" and rejects >2MB payloads
    await listUpstreamServers(db, "google:sec");
    const minuet = (await getUpstreamServerBySlug(db, "google:sec", "minuet"))!;
    let seenRedirectMode: RequestRedirect | undefined;
    const hugeFetch: typeof fetch = async (_input, init) => {
      seenRedirectMode = init?.redirect;
      return new Response("x".repeat(2 * 1024 * 1024 + 100), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };
    const syncRes = await syncUpstreamServer(db, minuet, TEST_ENC_KEY, {
      fetchImpl: hugeFetch,
    });
    expect(seenRedirectMode).toBe("error");
    expect(syncRes.ok).toBe(false);
    expect(syncRes.error).toMatch(/2 MB/i);

    // 3. Global security headers, fail-closed CSRF, and forbidden custom headers
    const origFetch = globalThis.fetch;
    globalThis.fetch = jwksFetch;
    try {
      const env: Env = { DB: db, AUTH_ISSUER, ENCRYPTION_KEY: TEST_ENC_KEY };
      const health = await app.request("https://mcpgw.n25tech.com/api/health", {}, env);
      expect(health.headers.get("X-Frame-Options")).toBe("DENY");
      expect(health.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(health.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");

      const webJwt = await signJwt({
        iss: AUTH_ISSUER,
        sub: "google:sec",
        aud: "https://mcpgw.n25tech.com",
        email: "sec@n25tech.com",
        scope: "app",
        iat: now,
        exp: now + 900,
      });
      const cookie = `${ACCESS_COOKIE_NAME}=${webJwt}`;

      // Missing Origin & Sec-Fetch-Site with Cookie -> 403
      const csrfRes = await app.request(
        "https://mcpgw.n25tech.com/api/servers",
        {
          method: "POST",
          headers: { Cookie: cookie, "Content-Type": "application/json" },
          body: JSON.stringify({ name: "Test", url: "https://example.com/mcp", authType: "none" }),
        },
        env,
      );
      expect(csrfRes.status).toBe(403);

      // Reserved header (Host) -> 400
      const badHeaderRes = await app.request(
        "https://mcpgw.n25tech.com/api/servers",
        {
          method: "POST",
          headers: {
            Cookie: cookie,
            Origin: "https://mcpgw.n25tech.com",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            name: "Bad",
            url: "https://example.com/mcp",
            authType: "headers",
            headers: { Host: "evil.internal" },
          }),
        },
        env,
      );
      expect(badHeaderRes.status).toBe(400);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

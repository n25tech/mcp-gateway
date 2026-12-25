import type { McpTool, TokenScope } from "../../shared/types";
import type { D1DatabaseLike } from "../types";
import { verifyN25Jwt } from "./jwt-verify";
import {
  callUpstreamMethod,
  syncUpstreamServer,
  UpstreamAuthError,
  UpstreamRpcError,
} from "./upstream-client";
import {
  listUpstreamServers,
  recordRequestLog,
  type UpstreamServerRecord,
} from "./upstream-store";

const PROTOCOL_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];
const MAX_MCP_BODY_BYTES = 512 * 1024;
const MAX_MCP_BATCH_SIZE = 20;
const TOOLS_CACHE_TTL_MS = 60 * 1000;
const MAX_TOOL_NAME_LENGTH = 64;
const MCP_SECURITY_HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};
const SERVER_INFO = {
  name: "mcp-gateway",
  title: "MCP Gateway",
  version: "1.0.0",
};

interface AuthenticatedMcpCaller {
  userId: string;
  name: string;
  scopes: TokenScope[];
}

interface JsonRpcMessage {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: Record<string, unknown>;
}

const rpcError = (
  id: string | number | null | undefined,
  code: number,
  message: string,
) => ({
  jsonrpc: "2.0" as const,
  id: id ?? null,
  error: { code, message },
});

const rpcResult = (id: string | number, result: unknown) => ({
  jsonrpc: "2.0" as const,
  id,
  result,
});

export function mcpUnauthorizedResponse(request?: Request): Response {
  const origin = request ? new URL(request.url).origin : "";
  const metadata = origin
    ? `, resource_metadata="${origin}/.well-known/oauth-protected-resource"`
    : "";
  return Response.json(
    rpcError(
      null,
      -32001,
      "A valid OAuth 2.1 access token from auth.n25tech.com is required.",
    ),
    {
      status: 401,
      headers: { "WWW-Authenticate": `Bearer realm="mcpgw"${metadata}` },
    },
  );
}

async function authenticateMcpBearerJwt(
  request: Request,
  {
    authIssuer,
    fetchImpl = fetch,
  }: { authIssuer: string; fetchImpl?: typeof fetch },
): Promise<AuthenticatedMcpCaller | null> {
  const header = request.headers.get("Authorization") || "";
  const bearer = header.match(/^Bearer\s+(\S+)$/i);
  if (!bearer) return null;

  const origin = new URL(request.url).origin;
  const verified = await verifyN25Jwt(bearer[1], {
    issuer: authIssuer,
    expectedAudience: `${origin}/api/mcp`,
    fetchImpl,
  });
  if (!verified) return null;

  const scopes = verified.scopes.filter(
    (s): s is TokenScope => s === "read" || s === "write",
  );
  if (!scopes.includes("read")) return null;

  return {
    userId: verified.userId,
    name: verified.clientName || verified.email || "AI Assistant",
    scopes,
  };
}

function shortStableHash(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

export function qualifyToolName(slug: string, toolName: string): string {
  const safeTool = toolName.replace(/[^a-zA-Z0-9_-]/g, "_");
  const candidate = `${slug}__${safeTool}`;
  if (candidate.length <= MAX_TOOL_NAME_LENGTH) {
    return candidate;
  }
  const suffix = `_${shortStableHash(toolName)}`;
  const prefix = `${slug}__`;
  const maxBody = Math.max(4, MAX_TOOL_NAME_LENGTH - prefix.length - suffix.length);
  return `${prefix}${safeTool.slice(0, maxBody)}${suffix}`;
}

const GATEWAY_STATUS_TOOL: McpTool = {
  name: "gateway__list_servers",
  title: "Gateway: List configured MCP servers",
  description:
    "[MCP Gateway] List all configured upstream MCP servers, their connection status, tool counts, and any setup instructions if an upstream needs OAuth or credentials.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  annotations: {
    title: "Gateway: List configured MCP servers",
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  },
};

function canCallToolWithScopes(
  tool: McpTool | undefined,
  scopes: TokenScope[],
): boolean {
  if (scopes.includes("write")) return true;
  return Boolean(tool?.annotations?.readOnlyHint === true);
}

function buildGatewayInstructions(servers: UpstreamServerRecord[]): string {
  const enabled = servers.filter((s) => s.enabled);
  const lines = [
    "MCP Gateway aggregates multiple remote MCP servers behind a single endpoint.",
    "Every upstream tool is prefixed with `<server_slug>__<tool_name>` (for example `minuet__get_context` or `tonik__get_context`).",
    "Call `gateway__list_servers` if you want to check which upstream MCP servers are enabled, connected, or need authentication in the dashboard.",
  ];
  for (const s of enabled) {
    if (s.cachedInstructions) {
      lines.push(`\n## ${s.name} (prefix: ${s.slug}__)\n${s.cachedInstructions}`);
    } else if (s.description) {
      lines.push(`\n## ${s.name} (prefix: ${s.slug}__)\n${s.description}`);
    }
  }
  return lines.join("\n");
}

interface GatewayContext {
  db: D1DatabaseLike;
  auth: AuthenticatedMcpCaller;
  encryptionKey: string | undefined;
  allowLocalhost: boolean;
  fetchImpl: typeof fetch;
}

async function getEnabledServersWithFreshTools(
  ctx: GatewayContext,
): Promise<UpstreamServerRecord[]> {
  const all = await listUpstreamServers(ctx.db, ctx.auth.userId);
  const enabled = all.filter((s) => s.enabled);
  const now = Date.now();

  await Promise.allSettled(
    enabled.map(async (server) => {
      const hasCredentials =
        server.authType === "none" || Boolean(server.credentialsEnc);
      const isFresh =
        server.lastStatus === "connected" &&
        server.lastSyncedAt !== null &&
        now - server.lastSyncedAt < TOOLS_CACHE_TTL_MS &&
        server.cachedTools.length > 0;

      if (isFresh || !hasCredentials) return;

      const synced = await syncUpstreamServer(
        ctx.db,
        server,
        ctx.encryptionKey,
        {
          timeoutMs: 8000,
          allowLocalhost: ctx.allowLocalhost,
          fetchImpl: ctx.fetchImpl,
        },
      );
      if (synced.ok) {
        server.cachedTools = synced.tools;
        server.cachedInstructions = synced.instructions;
        server.cachedCapabilities = synced.capabilities;
        server.lastStatus = "connected";
        server.lastError = null;
        server.lastSyncedAt = Date.now();
      }
    }),
  );

  return enabled;
}

function buildAggregatedTools(
  servers: UpstreamServerRecord[],
  scopes: TokenScope[],
): McpTool[] {
  const tools: McpTool[] = [GATEWAY_STATUS_TOOL];

  for (const server of servers) {
    if (!server.enabled) continue;
    const disabled = new Set(server.disabledTools);
    for (const tool of server.cachedTools) {
      if (disabled.has(tool.name)) continue;
      if (!canCallToolWithScopes(tool, scopes)) continue;

      const qualified = qualifyToolName(server.slug, tool.name);
      const prefixTag = `[${server.name}] `;
      const description = tool.description
        ? tool.description.startsWith(prefixTag)
          ? tool.description
          : `${prefixTag}${tool.description}`
        : `${prefixTag}${tool.title || tool.name}`;

      tools.push({
        ...tool,
        name: qualified,
        title: tool.title ? `${server.name}: ${tool.title}` : `${server.name}: ${tool.name}`,
        description,
        annotations: {
          ...tool.annotations,
          title: tool.annotations?.title
            ? `${server.name}: ${tool.annotations.title}`
            : `${server.name}: ${tool.title || tool.name}`,
        },
      });
    }
  }
  return tools;
}

async function handleToolCall(
  ctx: GatewayContext,
  params: Record<string, unknown> | undefined,
) {
  const name = params && typeof params.name === "string" ? params.name : "";
  const reply = (value: unknown, isError = false) => ({
    content: [
      {
        type: "text",
        text: typeof value === "string" ? value : JSON.stringify(value),
      },
    ],
    isError,
  });

  if (!name) return reply("Missing tool name.", true);

  if (name === GATEWAY_STATUS_TOOL.name) {
    const servers = await listUpstreamServers(ctx.db, ctx.auth.userId);
    return reply({
      gateway: "mcpgw.n25tech.com",
      tokenScopes: ctx.auth.scopes,
      servers: servers.map((s) => ({
        slug: s.slug,
        name: s.name,
        url: s.url,
        enabled: s.enabled,
        authType: s.authType,
        status: s.lastStatus,
        toolCount: s.cachedTools.length,
        disabledToolCount: s.disabledTools.length,
        error: s.lastError,
        actionRequired:
          s.enabled && s.lastStatus === "needs_auth"
            ? `Open https://mcpgw.n25tech.com and connect ${s.name} via OAuth or add a Bearer token.`
            : null,
      })),
    });
  }

  const sepIdx = name.indexOf("__");
  if (sepIdx <= 0) {
    return reply(
      `Unknown tool "${name}". Gateway tools use the format "<server_slug>__<tool_name>".`,
      true,
    );
  }

  const slug = name.slice(0, sepIdx);
  const rawToolSuffix = name.slice(sepIdx + 2);
  const allServers = await listUpstreamServers(ctx.db, ctx.auth.userId);
  const server = allServers.find((s) => s.slug === slug);

  if (!server) {
    return reply(`No configured MCP server with slug "${slug}".`, true);
  }
  if (!server.enabled) {
    return reply(
      `Upstream MCP server "${server.name}" is currently disabled in MCP Gateway.`,
      true,
    );
  }

  const matchedTool = server.cachedTools.find(
    (t) => qualifyToolName(server.slug, t.name) === name || t.name === rawToolSuffix,
  );
  const targetToolName = matchedTool?.name ?? rawToolSuffix;

  if (server.disabledTools.includes(targetToolName)) {
    return reply(
      `Tool "${targetToolName}" on ${server.name} is disabled in MCP Gateway.`,
      true,
    );
  }

  if (!canCallToolWithScopes(matchedTool, ctx.auth.scopes)) {
    return reply(
      `Your access token only has read-only scope and cannot invoke "${name}". Reconnect with All tools access via auth.n25tech.com.`,
      true,
    );
  }

  const args = (params?.arguments ?? {}) as Record<string, unknown>;
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return reply("Tool arguments must be an object.", true);
  }

  const startedAt = Date.now();
  try {
    const result = await callUpstreamMethod(
      ctx.db,
      server,
      ctx.encryptionKey,
      "tools/call",
      { name: targetToolName, arguments: args },
      { allowLocalhost: ctx.allowLocalhost, fetchImpl: ctx.fetchImpl },
    );

    await recordRequestLog(ctx.db, {
      userId: ctx.auth.userId,
      serverSlug: server.slug,
      toolName: targetToolName,
      actor: ctx.auth.name,
      status: "ok",
      durationMs: Date.now() - startedAt,
    }).catch(() => {});

    if (result && typeof result === "object" && "content" in result) {
      return result;
    }
    return reply(result ?? "OK");
  } catch (error) {
    const message =
      error instanceof UpstreamAuthError
        ? `${server.name} requires authentication: ${error.message} Open https://mcpgw.n25tech.com to reconnect ${server.name}.`
        : error instanceof UpstreamRpcError
          ? `${server.name} error: ${error.message}`
          : `Failed calling ${server.name}/${targetToolName}: ${error instanceof Error ? error.message : "Unknown error"}`;

    await recordRequestLog(ctx.db, {
      userId: ctx.auth.userId,
      serverSlug: server.slug,
      toolName: targetToolName,
      actor: ctx.auth.name,
      status: "error",
      durationMs: Date.now() - startedAt,
      errorMessage: message,
    }).catch(() => {});

    return reply(message, true);
  }
}

async function handlePromptsList(ctx: GatewayContext) {
  const servers = (await listUpstreamServers(ctx.db, ctx.auth.userId)).filter(
    (s) => s.enabled && s.cachedCapabilities.prompts,
  );
  const prompts: Array<Record<string, unknown>> = [];
  await Promise.allSettled(
    servers.map(async (server) => {
      const res = (await callUpstreamMethod(
        ctx.db,
        server,
        ctx.encryptionKey,
        "prompts/list",
        {},
        { timeoutMs: 6000, allowLocalhost: ctx.allowLocalhost, fetchImpl: ctx.fetchImpl },
      )) as { prompts?: Array<Record<string, unknown>> } | null;
      if (!res || !Array.isArray(res.prompts)) return;
      for (const p of res.prompts) {
        if (typeof p.name !== "string") continue;
        prompts.push({
          ...p,
          name: `${server.slug}__${p.name}`,
          description: p.description
            ? `[${server.name}] ${String(p.description)}`
            : `[${server.name}] ${p.name}`,
        });
      }
    }),
  );
  return { prompts };
}

async function handlePromptsGet(
  ctx: GatewayContext,
  params: Record<string, unknown> | undefined,
) {
  const name = params && typeof params.name === "string" ? params.name : "";
  const sepIdx = name.indexOf("__");
  if (sepIdx <= 0) {
    throw new UpstreamRpcError("Prompt name must include <slug>__ prefix.", -32602);
  }
  const slug = name.slice(0, sepIdx);
  const originalName = name.slice(sepIdx + 2);
  const servers = await listUpstreamServers(ctx.db, ctx.auth.userId);
  const server = servers.find((s) => s.slug === slug && s.enabled);
  if (!server) {
    throw new UpstreamRpcError(`Upstream server "${slug}" not found or disabled.`, -32602);
  }
  return callUpstreamMethod(
    ctx.db,
    server,
    ctx.encryptionKey,
    "prompts/get",
    { ...params, name: originalName },
    { allowLocalhost: ctx.allowLocalhost, fetchImpl: ctx.fetchImpl },
  );
}

async function handleResourcesList(ctx: GatewayContext) {
  const servers = (await listUpstreamServers(ctx.db, ctx.auth.userId)).filter(
    (s) => s.enabled && s.cachedCapabilities.resources,
  );
  const resources: Array<Record<string, unknown>> = [];
  await Promise.allSettled(
    servers.map(async (server) => {
      const res = (await callUpstreamMethod(
        ctx.db,
        server,
        ctx.encryptionKey,
        "resources/list",
        {},
        { timeoutMs: 6000, allowLocalhost: ctx.allowLocalhost, fetchImpl: ctx.fetchImpl },
      )) as { resources?: Array<Record<string, unknown>> } | null;
      if (!res || !Array.isArray(res.resources)) return;
      for (const r of res.resources) {
        if (typeof r.uri !== "string") continue;
        resources.push({
          ...r,
          uri: `mcpgw://${server.slug}/${encodeURIComponent(r.uri)}`,
          name: r.name ? `[${server.name}] ${String(r.name)}` : `[${server.name}] ${r.uri}`,
        });
      }
    }),
  );
  return { resources };
}

async function handleResourcesRead(
  ctx: GatewayContext,
  params: Record<string, unknown> | undefined,
) {
  const uri = params && typeof params.uri === "string" ? params.uri : "";
  const match = uri.match(/^mcpgw:\/\/([^/]+)\/(.+)$/);
  if (!match) {
    throw new UpstreamRpcError("Resource URI must use mcpgw://<slug>/<encoded-uri>.", -32602);
  }
  const slug = match[1];
  const originalUri = decodeURIComponent(match[2]);
  const servers = await listUpstreamServers(ctx.db, ctx.auth.userId);
  const server = servers.find((s) => s.slug === slug && s.enabled);
  if (!server) {
    throw new UpstreamRpcError(`Upstream server "${slug}" not found or disabled.`, -32602);
  }
  return callUpstreamMethod(
    ctx.db,
    server,
    ctx.encryptionKey,
    "resources/read",
    { uri: originalUri },
    { allowLocalhost: ctx.allowLocalhost, fetchImpl: ctx.fetchImpl },
  );
}

async function handleRpcMessage(ctx: GatewayContext, message: unknown) {
  if (
    !message ||
    typeof message !== "object" ||
    Array.isArray(message) ||
    (message as JsonRpcMessage).jsonrpc !== "2.0" ||
    typeof (message as JsonRpcMessage).method !== "string"
  ) {
    return rpcError(
      message && typeof message === "object"
        ? (message as JsonRpcMessage).id
        : null,
      -32600,
      "Invalid request",
    );
  }

  const { id, method, params } = message as JsonRpcMessage & { method: string };
  if (id === undefined || id === null) return null;

  try {
    switch (method) {
      case "initialize": {
        const requested =
          params && typeof params.protocolVersion === "string"
            ? params.protocolVersion
            : "";
        const servers = await listUpstreamServers(ctx.db, ctx.auth.userId);
        return rpcResult(id, {
          protocolVersion: PROTOCOL_VERSIONS.includes(requested)
            ? requested
            : PROTOCOL_VERSIONS[0],
          capabilities: { tools: {}, prompts: {}, resources: {} },
          serverInfo: SERVER_INFO,
          instructions: buildGatewayInstructions(servers),
        });
      }
      case "ping":
        return rpcResult(id, {});
      case "tools/list": {
        const enabled = await getEnabledServersWithFreshTools(ctx);
        return rpcResult(id, {
          tools: buildAggregatedTools(enabled, ctx.auth.scopes),
        });
      }
      case "tools/call":
        return rpcResult(id, await handleToolCall(ctx, params));
      case "prompts/list":
        return rpcResult(id, await handlePromptsList(ctx));
      case "prompts/get":
        return rpcResult(id, await handlePromptsGet(ctx, params));
      case "resources/list":
        return rpcResult(id, await handleResourcesList(ctx));
      case "resources/read":
        return rpcResult(id, await handleResourcesRead(ctx, params));
      default:
        return rpcError(id, -32601, `Method not found: ${method}`);
    }
  } catch (error) {
    if (error instanceof UpstreamRpcError) {
      return rpcError(id, error.code, error.message);
    }
    return rpcError(
      id,
      -32000,
      error instanceof Error ? error.message : "Gateway internal error",
    );
  }
}

export async function handleMcpPost(
  db: D1DatabaseLike,
  request: Request,
  {
    authIssuer,
    encryptionKey,
    allowLocalhost = false,
    fetchImpl = fetch,
  }: {
    authIssuer: string;
    encryptionKey: string | undefined;
    allowLocalhost?: boolean;
    fetchImpl?: typeof fetch;
  },
): Promise<Response> {
  const auth = await authenticateMcpBearerJwt(request, { authIssuer, fetchImpl });
  if (!auth) return mcpUnauthorizedResponse(request);

  const raw = await request.text();
  if (new TextEncoder().encode(raw).length > MAX_MCP_BODY_BYTES) {
    return Response.json(rpcError(null, -32600, "Request payload too large"), {
      status: 413,
      headers: MCP_SECURITY_HEADERS,
    });
  }

  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    return Response.json(rpcError(null, -32700, "Parse error"), {
      status: 400,
      headers: MCP_SECURITY_HEADERS,
    });
  }

  const ctx: GatewayContext = {
    db,
    auth,
    encryptionKey,
    allowLocalhost,
    fetchImpl,
  };

  if (Array.isArray(body)) {
    if (body.length > MAX_MCP_BATCH_SIZE) {
      return Response.json(
        rpcError(
          null,
          -32600,
          `Batch size exceeds limit of ${MAX_MCP_BATCH_SIZE}`,
        ),
        { status: 400, headers: MCP_SECURITY_HEADERS },
      );
    }
    const replies: unknown[] = [];
    for (const message of body) {
      const reply = await handleRpcMessage(ctx, message);
      if (reply) replies.push(reply);
    }
    return replies.length
      ? Response.json(replies, { headers: MCP_SECURITY_HEADERS })
      : new Response(null, { status: 202, headers: MCP_SECURITY_HEADERS });
  }

  const reply = await handleRpcMessage(ctx, body);
  return reply
    ? Response.json(reply, { headers: MCP_SECURITY_HEADERS })
    : new Response(null, { status: 202, headers: MCP_SECURITY_HEADERS });
}

export async function handleMcpGet(
  request: Request,
  {
    authIssuer,
    fetchImpl = fetch,
  }: { authIssuer: string; fetchImpl?: typeof fetch },
): Promise<Response> {
  const auth = await authenticateMcpBearerJwt(request, { authIssuer, fetchImpl });
  if (!auth) {
    return mcpUnauthorizedResponse(request);
  }
  return new Response(null, { status: 405, headers: { Allow: "POST" } });
}

export function handleMcpDelete(): Response {
  return new Response(null, { status: 405, headers: { Allow: "POST" } });
}

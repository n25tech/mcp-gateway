# MCP Gateway (`mcpgw.n25tech.com`)

A Cloudflare Workers + D1 **Model Context Protocol (MCP) Gateway** that aggregates multiple remote Streamable HTTP MCP servers behind a single authenticated endpoint (`https://mcpgw.n25tech.com/api/mcp`).

Configure your AI chat client **once** — then add, toggle, authenticate, and filter upstream MCP servers anytime from the web dashboard.

## Features

- **Pre-seeded defaults**: Automatically enables **Minuet** (`https://minuet.n25tech.com/api/mcp`) and **Tonik** (`https://tonik.n25tech.com/api/mcp`) for every signed-in user.
- **Single MCP Endpoint (`/api/mcp`)**:
  - Full **OAuth 2.1** server (PKCE `S256`, Dynamic Client Registration RFC 7591, RFC 9728/8414 `.well-known` discovery, refresh token rotation) — works directly with Claude.ai, Claude Desktop, ChatGPT, Cursor, and Gemini CLI.
  - **Personal Access Tokens** (`Authorization: Bearer mgw_...` or `?token=mgw_...`) with `read` (read-only tools) or `read` + `write` (all tools) scopes.
- **Flexible Upstream Authentication** (encrypted at rest with AES-256-GCM in D1):
  - **OAuth 2.1 Client**: 1-click "Connect with OAuth" with automatic RFC 9728/8414 discovery, Dynamic Client Registration, PKCE, and automatic refresh on `401`.
  - **Bearer Token**: Paste a personal access token (e.g. `mnt_...` or `tnk_...`).
  - **Custom Headers**: JSON key-value headers (e.g. `X-API-Key`).
  - **Public / No Auth**.
- **Collision-Free Tool Aggregation**:
  - Tools are namespaced as `<server_slug>__<tool_name>` (e.g. `minuet__get_context`, `tonik__get_context`), automatically capped at 64 characters for OpenAI/Claude/Gemini compatibility.
  - Per-tool enable/disable toggles and live activity logs in the dashboard.
  - Supports both JSON and `text/event-stream` (SSE) Streamable HTTP upstream MCP responses as well as stateful `Mcp-Session-Id` upstreams.

## Local Development

```bash
npm install
cp .dev.vars.example .dev.vars   # fill in GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, ENCRYPTION_KEY
npm run db:migrate               # apply local D1 schema
npm run dev                      # Vite + Cloudflare Worker dev server
```

## Verification

```bash
npm run typecheck
npm test
npm run build
```

## Cloudflare Deployment (`mcpgw.n25tech.com`)

1. Create the D1 database and update `database_id` in `wrangler.jsonc`:
   ```bash
   npx wrangler d1 create mcpgw
   npm run db:migrate:remote
   ```
2. Set production secrets:
   ```bash
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   npx wrangler secret put ENCRYPTION_KEY
   ```
3. Add `https://mcpgw.n25tech.com/api/auth/callback` as an authorized redirect URI on your Google OAuth Web client.
4. Deploy:
   ```bash
   npm run deploy
   ```

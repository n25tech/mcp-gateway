# MCP Gateway (`mcpgw.n25tech.com`)

A Cloudflare Workers + D1 **Model Context Protocol (MCP) Gateway** that aggregates multiple remote Streamable HTTP MCP servers behind a single OAuth 2.1 endpoint (`https://mcpgw.n25tech.com/api/mcp`).

Authentication and OAuth 2.1 authorization are delegated to **`https://auth.n25tech.com`** (`../auth`) — `mcpgw` is a stateless `ES256` JWT-verifying Resource Server with zero local auth/token tables and no Google OAuth secrets.

## Features

- **Pre-seeded defaults**: Automatically enables **Minuet** (`https://minuet.n25tech.com/api/mcp`) and **Tonik** (`https://tonik.n25tech.com/api/mcp`) for every signed-in user.
- **Stateless OAuth 2.1 Resource Server (`/api/mcp`)**:
  - Publishes RFC 9728 metadata at `/.well-known/oauth-protected-resource` pointing to `https://auth.n25tech.com`.
  - Verifies `ES256` Bearer JWTs against `https://auth.n25tech.com/.well-known/jwks.json` with strict `iss`, `aud`, and `exp` checks.
  - Enforces `read` vs `write` scopes across all aggregated tools.
- **Browser Dashboard SSO**:
  - Uses OAuth 2.1 + PKCE against `auth.n25tech.com` (`client_id: mcpgw-web`) with host-only `HttpOnly` cookies (`mcpgw_access` + `mcpgw_refresh` with transparent silent refresh).
- **Flexible Upstream Authentication** (encrypted at rest with AES-256-GCM in D1):
  - **OAuth 2.1 Client** (auto-discovery, DCR, PKCE, auto-refresh on `401`), **Bearer Token**, **Custom Headers**, or **Public**.
- **Collision-Free Tool Aggregation**:
  - Namespaces tools as `<server_slug>__<tool_name>` (64-char safe), supports JSON + SSE Streamable HTTP upstreams and stateful `Mcp-Session-Id` servers, per-tool enable/disable toggles, and call logs.

## Verification

```bash
npm run typecheck
npm test
npm run build
```

## Cloudflare Deployment (`mcpgw.n25tech.com`)

1. Apply D1 schema:
   ```bash
   npm run db:migrate:remote
   ```
2. Set the single required Worker secret:
   ```bash
   npx wrangler secret put ENCRYPTION_KEY
   ```
3. Deploy via Cloudflare Workers Builds (`npm run build`) or `npm run deploy`.

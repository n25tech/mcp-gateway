-- MCP Gateway D1 Schema
-- Authentication & OAuth 2.1 tokens are handled centrally by auth.n25tech.com (ES256 JWTs).
-- This database stores only per-user upstream MCP configurations, encrypted credentials, and logs.

CREATE TABLE IF NOT EXISTS user_profiles (
  user_id TEXT PRIMARY KEY,
  defaults_seeded INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

-- Per-user configured upstream MCP servers.
CREATE TABLE IF NOT EXISTS upstream_servers (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  is_default INTEGER NOT NULL DEFAULT 0,
  auth_type TEXT NOT NULL DEFAULT 'oauth',
  credentials_enc TEXT,
  oauth_meta_json TEXT,
  disabled_tools_json TEXT NOT NULL DEFAULT '[]',
  cached_tools_json TEXT NOT NULL DEFAULT '[]',
  cached_instructions TEXT NOT NULL DEFAULT '',
  cached_capabilities_json TEXT NOT NULL DEFAULT '{}',
  last_synced_at INTEGER,
  last_status TEXT NOT NULL DEFAULT 'untested',
  last_error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(user_id, slug)
);
CREATE INDEX IF NOT EXISTS idx_upstream_servers_user ON upstream_servers(user_id);

-- Short-lived PKCE states when connecting an upstream MCP via OAuth 2.1.
CREATE TABLE IF NOT EXISTS upstream_oauth_states (
  state_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
  server_id TEXT NOT NULL REFERENCES upstream_servers(id) ON DELETE CASCADE,
  code_verifier_enc TEXT NOT NULL,
  token_endpoint TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret_enc TEXT,
  auth_method TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upstream_oauth_states_expires ON upstream_oauth_states(expires_at);

-- Recent gateway tool invocations for visibility & debugging.
CREATE TABLE IF NOT EXISTS request_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES user_profiles(user_id) ON DELETE CASCADE,
  server_slug TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  actor TEXT NOT NULL,
  status TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  error_message TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_logs_user_at ON request_logs(user_id, created_at DESC);

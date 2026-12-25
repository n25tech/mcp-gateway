export type UpstreamAuthType = "oauth" | "bearer" | "headers" | "none";

export type UpstreamStatus = "untested" | "connected" | "needs_auth" | "error";

export type TokenScope = "read" | "write";

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  avatarUrl?: string;
}

export interface PublicUpstreamServer {
  id: string;
  slug: string;
  name: string;
  description: string;
  url: string;
  enabled: boolean;
  isDefault: boolean;
  authType: UpstreamAuthType;
  hasCredentials: boolean;
  credentialHint: string | null;
  oauthConnected: boolean;
  oauthExpiresAt: number | null;
  oauthHasRefresh: boolean;
  oauthClientId: string | null;
  disabledTools: string[];
  tools: McpTool[];
  instructions: string;
  lastSyncedAt: number | null;
  lastStatus: UpstreamStatus;
  lastError: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface PublicToken {
  id: string;
  name: string;
  scopes: TokenScope[];
  createdAt: number;
  expiresAt: number | null;
  lastUsedAt: number | null;
}

export interface RequestLogEntry {
  id: string;
  serverSlug: string;
  toolName: string;
  actor: string;
  status: "ok" | "error";
  durationMs: number;
  errorMessage: string | null;
  createdAt: number;
}

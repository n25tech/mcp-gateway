import type { AuthUser } from "../shared/types";

export type { AuthUser };

export interface D1PreparedStatementLike {
  bind: (...values: unknown[]) => D1PreparedStatementLike;
  first: <T = Record<string, unknown>>() => Promise<T | null>;
  all: <T = Record<string, unknown>>() => Promise<{ results: T[] }>;
  run: () => Promise<{ success?: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare: (query: string) => D1PreparedStatementLike;
}

export interface RateLimitLike {
  limit: (options: { key: string }) => Promise<{ success: boolean }>;
}

export interface Env {
  ASSETS?: {
    fetch: (request: Request) => Promise<Response>;
  };
  DB?: D1DatabaseLike;
  AUTH_LIMITER?: RateLimitLike;
  WRITE_LIMITER?: RateLimitLike;
  MCP_LIMITER?: RateLimitLike;
  APP_HOST?: string;
  /** Centralized auth.n25tech.com issuer URL (default: https://auth.n25tech.com) */
  AUTH_ISSUER?: string;
  /** First-party OAuth client ID registered on auth.n25tech.com (default: mcpgw-web) */
  AUTH_CLIENT_ID?: string;
  /** Secret used to encrypt upstream MCP credentials at rest (AES-256-GCM) */
  ENCRYPTION_KEY?: string;
}

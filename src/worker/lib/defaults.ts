import type { UpstreamAuthType } from "../../shared/types";

export interface DefaultUpstreamSeed {
  slug: string;
  name: string;
  description: string;
  url: string;
  authType: UpstreamAuthType;
  enabled: boolean;
}

/**
 * Default MCP servers automatically seeded for each user on first sign-in.
 * Both Minuet and Tonik expose stateless Streamable HTTP MCP endpoints at /api/mcp
 * with full OAuth 2.1 (PKCE + DCR) and personal access token support.
 */
export const DEFAULT_UPSTREAM_SERVERS: readonly DefaultUpstreamSeed[] = [
  {
    slug: "minuet",
    name: "Minuet",
    description: "Notes, checklists, pomodoro & calendar at minuet.n25tech.com",
    url: "https://minuet.n25tech.com/api/mcp",
    authType: "oauth",
    enabled: true,
  },
  {
    slug: "tonik",
    name: "Tonik",
    description:
      "Guitar & harmonica practice, songs, skill tree & theory at tonik.n25tech.com",
    url: "https://tonik.n25tech.com/api/mcp",
    authType: "oauth",
    enabled: true,
  },
] as const;

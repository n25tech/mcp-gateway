import type {
  AuthUser,
  PublicToken,
  PublicUpstreamServer,
  RequestLogEntry,
  TokenScope,
  UpstreamAuthType,
} from "../shared/types";

async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  const res = await fetch(path, {
    credentials: "same-origin",
    ...init,
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...(init.headers ?? {}),
    },
  });
  const text = await res.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      // ignore
    }
  }
  if (!res.ok) {
    throw new Error(
      typeof data.error === "string"
        ? data.error
        : `Request failed (HTTP ${res.status})`,
    );
  }
  return data as T;
}

export function fetchAuthMe() {
  return apiFetch<{
    authenticated: boolean;
    authEnabled: boolean;
    user: AuthUser | null;
  }>("/api/auth/me");
}

export function logout() {
  return apiFetch<{ ok: true }>("/api/auth/logout", { method: "POST" });
}

export function fetchServers() {
  return apiFetch<{ servers: PublicUpstreamServer[] }>("/api/servers");
}

export function createServer(payload: {
  name: string;
  slug?: string;
  description?: string;
  url: string;
  enabled?: boolean;
  authType: UpstreamAuthType;
  bearerToken?: string;
  headers?: Record<string, string>;
  oauthClientId?: string;
  oauthClientSecret?: string;
}) {
  return apiFetch<{ server: PublicUpstreamServer }>("/api/servers", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function updateServer(
  id: string,
  payload: {
    name?: string;
    slug?: string;
    description?: string;
    url?: string;
    enabled?: boolean;
    authType?: UpstreamAuthType;
    bearerToken?: string;
    headers?: Record<string, string>;
    clearCredentials?: boolean;
    oauthClientId?: string | null;
    oauthClientSecret?: string;
    disabledTools?: string[];
  },
) {
  return apiFetch<{ server: PublicUpstreamServer }>(`/api/servers/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export function deleteServer(id: string) {
  return apiFetch<{ deleted: string }>(`/api/servers/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export function syncServer(id: string) {
  return apiFetch<{
    ok: boolean;
    error: string | null;
    server: PublicUpstreamServer | null;
  }>(`/api/servers/${encodeURIComponent(id)}/sync`, { method: "POST" });
}

export function startServerOAuth(id: string) {
  return apiFetch<{ authorizeUrl: string }>(
    `/api/servers/${encodeURIComponent(id)}/oauth/start`,
    { method: "POST" },
  );
}

export function restoreDefaults() {
  return apiFetch<{ added: number; servers: PublicUpstreamServer[] }>(
    "/api/servers/restore-defaults",
    { method: "POST" },
  );
}

export function fetchTokens() {
  return apiFetch<{ tokens: PublicToken[] }>("/api/tokens");
}

export function createAccessToken(payload: {
  name: string;
  scopes: TokenScope[];
  expiresInDays: number;
}) {
  return apiFetch<PublicToken & { token: string }>("/api/tokens", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function revokeAccessToken(id: string) {
  return apiFetch<{ revoked: string }>(
    `/api/tokens?id=${encodeURIComponent(id)}`,
    { method: "DELETE" },
  );
}

export function fetchLogs() {
  return apiFetch<{ logs: RequestLogEntry[] }>("/api/logs");
}

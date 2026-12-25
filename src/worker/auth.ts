import type { Context } from "hono";
import { bytesToBase64Url, timingSafeEqual } from "./lib/crypto";
import { verifyN25Jwt } from "./lib/jwt-verify";
import type { AuthUser, Env } from "./types";

export const ACCESS_COOKIE_NAME = "mcpgw_access";
export const REFRESH_COOKIE_NAME = "mcpgw_refresh";
export const PKCE_COOKIE_NAME = "mcpgw_pkce";

const ACCESS_COOKIE_MAX_AGE_SEC = 30 * 60; // 30 minutes
const REFRESH_COOKIE_MAX_AGE_SEC = 30 * 86400; // 30 days

export { timingSafeEqual };

export function getAuthIssuer(env: Env | undefined): string {
  return (env?.AUTH_ISSUER || "https://auth.n25tech.com").replace(/\/+$/, "");
}

export function getAuthClientId(env: Env | undefined): string {
  return env?.AUTH_CLIENT_ID || "mcpgw-web";
}

export function generateRandomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function parseCookieHeader(
  header: string | undefined,
): Record<string, string> {
  if (!header) return {};
  const map: Record<string, string> = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        map[key] = decodeURIComponent(val);
      } catch {
        map[key] = val;
      }
    }
  }
  return map;
}

export function formatCookie(
  name: string,
  value: string,
  options: {
    maxAgeSec: number;
    secure: boolean;
    httpOnly?: boolean;
    sameSite?: "Lax" | "Strict";
    path?: string;
  },
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${options.path ?? "/"}`,
    `Max-Age=${options.maxAgeSec}`,
    `SameSite=${options.sameSite ?? "Lax"}`,
  ];
  if (options.httpOnly !== false) parts.push("HttpOnly");
  if (options.secure) parts.push("Secure");
  return parts.join("; ");
}

export function isHttpsRequest(req: Request): boolean {
  return new URL(req.url).protocol === "https:";
}

export function isLocalhostOrigin(url: string): boolean {
  try {
    const host = new URL(url).hostname;
    return host === "localhost" || host === "127.0.0.1";
  } catch {
    return false;
  }
}

export function verifySameOrigin(req: Request): boolean {
  const reqOrigin = new URL(req.url).origin;
  const origin = req.headers.get("Origin");
  if (origin) return origin === reqOrigin;
  const secFetchSite = req.headers.get("Sec-Fetch-Site");
  if (secFetchSite) {
    return secFetchSite === "same-origin";
  }
  // Fail closed for cookie-authenticated requests missing Origin & Sec-Fetch-Site
  return !req.headers.get("Cookie");
}

export function setAuthCookies(
  c: Context<{ Bindings: Env }>,
  {
    accessToken,
    refreshToken,
    expiresIn,
  }: { accessToken: string; refreshToken?: string; expiresIn?: number },
) {
  const secure = isHttpsRequest(c.req.raw);
  c.header(
    "Set-Cookie",
    formatCookie(ACCESS_COOKIE_NAME, accessToken, {
      maxAgeSec: expiresIn ?? ACCESS_COOKIE_MAX_AGE_SEC,
      secure,
      httpOnly: true,
      sameSite: "Lax",
    }),
    { append: true },
  );
  if (refreshToken) {
    c.header(
      "Set-Cookie",
      formatCookie(REFRESH_COOKIE_NAME, refreshToken, {
        maxAgeSec: REFRESH_COOKIE_MAX_AGE_SEC,
        secure,
        httpOnly: true,
        sameSite: "Lax",
      }),
      { append: true },
    );
  }
}

export function clearAuthCookies(c: Context<{ Bindings: Env }>) {
  const secure = isHttpsRequest(c.req.raw);
  c.header(
    "Set-Cookie",
    formatCookie(ACCESS_COOKIE_NAME, "", {
      maxAgeSec: 0,
      secure,
      httpOnly: true,
      sameSite: "Lax",
    }),
    { append: true },
  );
  c.header(
    "Set-Cookie",
    formatCookie(REFRESH_COOKIE_NAME, "", {
      maxAgeSec: 0,
      secure,
      httpOnly: true,
      sameSite: "Lax",
    }),
    { append: true },
  );
}

/**
 * Verifies the user's host-only HttpOnly ES256 JWT cookie (`mcpgw_access`) against auth.n25tech.com JWKS.
 * If expired/missing and `mcpgw_refresh` is present, transparently refreshes and rotates cookies.
 */
export async function getAuthenticatedUser(
  c: Context<{ Bindings: Env }>,
  fetchImpl: typeof fetch = fetch,
): Promise<AuthUser | null> {
  const issuer = getAuthIssuer(c.env);
  const clientId = getAuthClientId(c.env);
  const origin = new URL(c.req.url).origin;
  const cookies = parseCookieHeader(c.req.header("Cookie"));

  const accessToken = cookies[ACCESS_COOKIE_NAME];
  if (accessToken) {
    const verified = await verifyN25Jwt(accessToken, {
      issuer,
      expectedAudience: origin,
      fetchImpl,
    });
    if (verified) {
      return {
        id: verified.userId,
        email: verified.email,
        name: verified.name,
        avatarUrl: verified.avatarUrl,
      };
    }
  }

  // Silent refresh using host-only refresh cookie
  const refreshToken = cookies[REFRESH_COOKIE_NAME];
  if (!refreshToken) return null;

  try {
    const res = await fetchImpl(`${issuer}/oauth/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        refresh_token: refreshToken,
        resource: origin,
      }).toString(),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) {
      clearAuthCookies(c);
      return null;
    }
    const data = (await res.json()) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
    };
    if (!data.access_token) {
      clearAuthCookies(c);
      return null;
    }
    const verified = await verifyN25Jwt(data.access_token, {
      issuer,
      expectedAudience: origin,
      fetchImpl,
    });
    if (!verified) {
      clearAuthCookies(c);
      return null;
    }
    setAuthCookies(c, {
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
      expiresIn: data.expires_in,
    });
    return {
      id: verified.userId,
      email: verified.email,
      name: verified.name,
      avatarUrl: verified.avatarUrl,
    };
  } catch {
    return null;
  }
}

import { base64UrlToBytes } from "./crypto";

export interface VerifiedJwt {
  userId: string;
  email: string;
  name: string;
  avatarUrl?: string;
  scopes: string[];
  clientId: string;
  clientName: string;
  aud: string;
  exp: number;
}

interface JwkEntry {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  kid?: string;
  alg?: string;
  use?: string;
}

interface JwksCacheEntry {
  fetchedAt: number;
  keys: Map<string, CryptoKey>;
}

const JWKS_TTL_MS = 5 * 60 * 1000;
const JWKS_MIN_REFRESH_INTERVAL_MS = 30 * 1000;
const CLOCK_SKEW_SEC = 30;
const jwksCache = new Map<string, JwksCacheEntry>();

export function clearJwksCache() {
  jwksCache.clear();
}

async function importJwksKeys(keys: JwkEntry[]): Promise<Map<string, CryptoKey>> {
  const map = new Map<string, CryptoKey>();
  for (const jwk of keys) {
    if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y || !jwk.kid) {
      continue;
    }
    try {
      const cryptoKey = await crypto.subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      map.set(jwk.kid, cryptoKey);
    } catch {
      // skip invalid JWK entries
    }
  }
  return map;
}

async function getVerifyKey(
  issuer: string,
  kid: string,
  {
    forceRefresh = false,
    fetchImpl = fetch,
  }: { forceRefresh?: boolean; fetchImpl?: typeof fetch } = {},
): Promise<CryptoKey | null> {
  const normalizedIssuer = issuer.replace(/\/+$/, "");
  const now = Date.now();
  const cached = jwksCache.get(normalizedIssuer);

  if (cached) {
    const age = now - cached.fetchedAt;
    if (!forceRefresh && age < JWKS_TTL_MS) {
      return cached.keys.get(kid) ?? null;
    }
    // Cooldown prevents unknown-kid floods from amplifying JWKS fetches
    if (forceRefresh && age < JWKS_MIN_REFRESH_INTERVAL_MS) {
      return cached.keys.get(kid) ?? null;
    }
  }

  const res = await fetchImpl(`${normalizedIssuer}/.well-known/jwks.json`, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) return null;

  const body = (await res.json()) as { keys?: JwkEntry[] };
  if (!body || !Array.isArray(body.keys)) return null;

  const keys = await importJwksKeys(body.keys);
  jwksCache.set(normalizedIssuer, { fetchedAt: now, keys });
  return keys.get(kid) ?? null;
}

/**
 * Verifies an ES256 JWT issued by auth.n25tech.com against its public JWKS.
 * Hardcodes ES256, checks signature, iss, aud, and exp.
 */
export async function verifyN25Jwt(
  token: string,
  {
    issuer,
    expectedAudience,
    nowSec = Math.floor(Date.now() / 1000),
    fetchImpl = fetch,
  }: {
    issuer: string;
    expectedAudience: string;
    nowSec?: number;
    fetchImpl?: typeof fetch;
  },
): Promise<VerifiedJwt | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;

  let header: { alg?: unknown; kid?: unknown };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(
      new TextDecoder().decode(base64UrlToBytes(headerB64)),
    ) as { alg?: unknown; kid?: unknown };
    payload = JSON.parse(
      new TextDecoder().decode(base64UrlToBytes(payloadB64)),
    ) as Record<string, unknown>;
  } catch {
    return null;
  }

  // Strictly enforce ES256 — never accept alg:none or symmetric HS256
  if (header.alg !== "ES256" || typeof header.kid !== "string" || !header.kid) {
    return null;
  }

  const normalizedIssuer = issuer.replace(/\/+$/, "");
  const normalizedAud = expectedAudience.replace(/\/+$/, "");

  if (
    typeof payload.iss !== "string" ||
    payload.iss.replace(/\/+$/, "") !== normalizedIssuer
  ) {
    return null;
  }

  const audMatch =
    typeof payload.aud === "string"
      ? payload.aud.replace(/\/+$/, "") === normalizedAud
      : Array.isArray(payload.aud) &&
        payload.aud.some(
          (a) => typeof a === "string" && a.replace(/\/+$/, "") === normalizedAud,
        );
  if (!audMatch) return null;

  if (typeof payload.sub !== "string" || !payload.sub) return null;
  if (
    typeof payload.exp !== "number" ||
    payload.exp <= nowSec - CLOCK_SKEW_SEC
  ) {
    return null;
  }
  if (
    typeof payload.nbf === "number" &&
    payload.nbf > nowSec + CLOCK_SKEW_SEC
  ) {
    return null;
  }

  // Verify signature using cached JWKS (refetch once on unknown kid for key rotation)
  let verifyKey = await getVerifyKey(normalizedIssuer, header.kid, {
    forceRefresh: false,
    fetchImpl,
  });
  if (!verifyKey) {
    verifyKey = await getVerifyKey(normalizedIssuer, header.kid, {
      forceRefresh: true,
      fetchImpl,
    });
  }
  if (!verifyKey) return null;

  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    sigBytes = base64UrlToBytes(sigB64);
  } catch {
    return null;
  }

  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    verifyKey,
    sigBytes,
    new TextEncoder().encode(`${headerB64}.${payloadB64}`),
  );
  if (!valid) return null;

  const scopes =
    typeof payload.scope === "string"
      ? payload.scope.split(/\s+/).filter(Boolean)
      : [];

  return {
    userId: payload.sub,
    email: typeof payload.email === "string" ? payload.email : "",
    name:
      typeof payload.name === "string"
        ? payload.name
        : typeof payload.email === "string"
          ? payload.email
          : payload.sub,
    avatarUrl:
      typeof payload.picture === "string" ? payload.picture : undefined,
    scopes,
    clientId: typeof payload.client_id === "string" ? payload.client_id : "",
    clientName:
      typeof payload.client_name === "string"
        ? payload.client_name
        : "AI Assistant",
    aud: normalizedAud,
    exp: payload.exp,
  };
}

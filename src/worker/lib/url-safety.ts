const PRIVATE_IPV4_PATTERNS = [
  /^127\./,
  /^10\./,
  /^0\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
];

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
]);

function isPrivateOrBlockedHost(hostname: string, allowLoopback: boolean): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (allowLoopback && (lower === "localhost" || lower === "127.0.0.1" || lower === "::1")) {
    return false;
  }
  if (BLOCKED_HOSTNAMES.has(lower)) return true;
  if (lower.endsWith(".local") || lower.endsWith(".internal") || lower.endsWith(".localhost")) {
    return true;
  }
  if (PRIVATE_IPV4_PATTERNS.some((re) => re.test(lower))) return true;
  // IPv6 loopback, link-local, unique local, IPv4-mapped
  if (
    lower === "::1" ||
    lower === "::" ||
    lower.startsWith("fe80:") ||
    lower.startsWith("fc") ||
    lower.startsWith("fd") ||
    lower.startsWith("::ffff:")
  ) {
    return true;
  }
  return false;
}

export function validateUpstreamUrl(
  rawUrl: string,
  options: { selfOrigin?: string; allowLocalhost?: boolean } = {},
): { ok: true; url: URL } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, error: "Enter a valid MCP server URL." };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Invalid URL format." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "URL must not embed credentials." };
  }
  if (parsed.hash) {
    return { ok: false, error: "URL must not include a #fragment." };
  }

  const allowLoopback = Boolean(options.allowLocalhost);
  if (parsed.protocol === "http:") {
    const lower = parsed.hostname.toLowerCase();
    if (!allowLoopback || (lower !== "localhost" && lower !== "127.0.0.1")) {
      return { ok: false, error: "Upstream MCP URLs must use https://." };
    }
  } else if (parsed.protocol !== "https:") {
    return { ok: false, error: "Upstream MCP URLs must use https://." };
  }

  if (isPrivateOrBlockedHost(parsed.hostname, allowLoopback)) {
    return { ok: false, error: "Private or internal network addresses are not allowed." };
  }

  if (options.selfOrigin) {
    try {
      const selfUrl = new URL(options.selfOrigin);
      if (parsed.origin === selfUrl.origin) {
        return {
          ok: false,
          error: "Cannot configure MCP Gateway as an upstream of itself.",
        };
      }
    } catch {
      // ignore invalid selfOrigin
    }
  }

  return { ok: true, url: parsed };
}

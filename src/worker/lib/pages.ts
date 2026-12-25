import { escapeHtml } from "./crypto";
import { ACCESS_LEVELS, type AccessLevelKey } from "./oauth";

const SHARED_STYLES = `
  :root {
    --bg: #f4f6fa; --card: #ffffff; --text: #111827; --muted: #4b5563;
    --border: #d8e0ec; --accent: #2563eb; --accent-text: #ffffff;
    --hover: rgba(37,99,235,0.06);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b101b; --card: #121a2b; --text: #f3f6fc; --muted: #9aa9c4;
      --border: #24324d; --accent: #60a5fa; --accent-text: #07111f;
      --hover: rgba(96,165,250,0.09);
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; min-height: 100dvh; padding: 1.5rem;
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.55;
  }
  a { color: var(--accent); }
`;

export function oauthHtmlPage(
  title: string,
  body: string,
  {
    status = 200,
    headers = {},
  }: { status?: number; headers?: Record<string, string> } = {},
): Response {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="light dark">
  <title>${escapeHtml(title)} · MCP Gateway</title>
  <style>
    ${SHARED_STYLES}
    body { display: grid; place-items: center; }
    .card {
      width: min(30rem, 100%); padding: 1.75rem; border-radius: 18px;
      background: var(--card); border: 1px solid var(--border);
      box-shadow: 0 12px 32px rgba(0,0,0,0.16);
    }
    h1 { margin: 0 0 0.5rem; font-size: 1.35rem; }
    p { margin: 0 0 1rem; color: var(--muted); }
    .account { font-size: 0.9rem; color: var(--text); margin-bottom: 1rem; }
    .levels { display: flex; flex-direction: column; gap: 0.55rem; margin: 0 0 1.25rem; }
    .level {
      display: flex; align-items: flex-start; gap: 0.65rem;
      padding: 0.7rem 0.85rem; border: 1px solid var(--border); border-radius: 10px;
      cursor: pointer;
    }
    .level:has(input:checked) { border-color: var(--accent); background: var(--hover); }
    .level input { margin-top: 0.25rem; accent-color: var(--accent); }
    .level span { display: flex; flex-direction: column; gap: 0.15rem; }
    .level small { color: var(--muted); font-size: 0.84rem; }
    .actions { display: flex; gap: 0.6rem; justify-content: flex-end; }
    button, .btn-link {
      display: inline-flex; align-items: center; justify-content: center; gap: 0.45rem;
      font: inherit; padding: 0.6rem 1.2rem; border-radius: 10px; cursor: pointer;
      border: 1px solid var(--border); background: transparent; color: var(--text);
      text-decoration: none;
    }
    button.primary, .btn-link.primary {
      border-color: var(--accent); background: var(--accent);
      color: var(--accent-text); font-weight: 600;
    }
    .error { color: #e05252; font-size: 0.9rem; margin-top: 0.75rem; }
    .legal { margin-top: 1.1rem; font-size: 0.8rem; color: var(--muted); text-align: center; }
    .legal a { color: inherit; }
  </style>
</head>
<body>
  <main class="card">${body}</main>
</body>
</html>`;

  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "same-origin",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'",
      ...headers,
    },
  });
}

export function renderOAuthSignInPage(
  clientName: string,
  returnPath: string,
  authConfigured: boolean,
): Response {
  const loginHref = `/api/auth/google/start?return_to=${encodeURIComponent(returnPath)}`;
  const body = `
    <h1>Sign in to MCP Gateway</h1>
    <p><strong>${escapeHtml(clientName)}</strong> wants to connect to your unified MCP Gateway (Minuet, Tonik, and your configured MCP servers). Sign in with Google to continue.</p>
    ${
      authConfigured
        ? `<div class="actions" style="justify-content: flex-start;">
             <a class="btn-link primary" href="${escapeHtml(loginHref)}">Sign in with Google</a>
           </div>`
        : `<p class="error">Google Sign-In is not configured on this deployment yet.</p>`
    }
    <p class="legal"><a href="/privacy" target="_blank" rel="noopener">Privacy Policy</a> · <a href="/terms" target="_blank" rel="noopener">Terms of Service</a></p>`;

  return oauthHtmlPage("Sign in", body);
}

export function renderOAuthConsentPage({
  clientName,
  userLabel,
  enabledServerNames,
  params,
  csrf,
  defaultLevel,
  csrfCookieHeader,
}: {
  clientName: string;
  userLabel: string;
  enabledServerNames: string[];
  params: Record<string, string>;
  csrf: string;
  defaultLevel: AccessLevelKey;
  csrfCookieHeader: string;
}): Response {
  const hiddenFields = [
    "client_id",
    "redirect_uri",
    "response_type",
    "code_challenge",
    "code_challenge_method",
    "state",
    "scope",
    "resource",
  ]
    .filter((name) => params[name] !== undefined)
    .map(
      (name) =>
        `<input type="hidden" name="${name}" value="${escapeHtml(params[name])}">`,
    )
    .join("\n");

  const levelInputs = (
    Object.entries(ACCESS_LEVELS) as Array<
      [AccessLevelKey, (typeof ACCESS_LEVELS)[AccessLevelKey]]
    >
  )
    .map(
      ([value, level]) => `
      <label class="level">
        <input type="radio" name="level" value="${value}"${value === defaultLevel ? " checked" : ""}>
        <span><strong>${escapeHtml(level.label)}</strong><small>${escapeHtml(level.detail)}</small></span>
      </label>`,
    )
    .join("");

  const serversNote = enabledServerNames.length
    ? `<p class="account">Enabled upstreams: <strong>${escapeHtml(enabledServerNames.join(", "))}</strong></p>`
    : "";

  const body = `
    <h1>Connect ${escapeHtml(clientName)}</h1>
    <p><strong>${escapeHtml(clientName)}</strong> is asking to access your MCP Gateway at <code>mcpgw.n25tech.com</code>. You can toggle servers or revoke access anytime in the dashboard.</p>
    <p class="account">Signed in as <strong>${escapeHtml(userLabel)}</strong></p>
    ${serversNote}
    <form method="POST" action="/api/oauth/authorize">
      ${hiddenFields}
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <div class="levels">${levelInputs}</div>
      <div class="actions">
        <button type="submit" name="decision" value="deny">Cancel</button>
        <button type="submit" name="decision" value="allow" class="primary">Allow access</button>
      </div>
    </form>
    <p class="legal"><a href="/privacy" target="_blank" rel="noopener">Privacy Policy</a> · <a href="/terms" target="_blank" rel="noopener">Terms of Service</a></p>`;

  return oauthHtmlPage(`Connect ${clientName}`, body, {
    headers: { "Set-Cookie": csrfCookieHeader },
  });
}

function legalPage(title: string, body: string): Response {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="light dark">
  <title>${escapeHtml(title)} · MCP Gateway</title>
  <style>
    ${SHARED_STYLES}
    main {
      max-width: 44rem; margin: 1rem auto; padding: 2rem; border-radius: 18px;
      background: var(--card); border: 1px solid var(--border);
      box-shadow: 0 12px 32px rgba(0,0,0,0.12);
    }
    h1 { margin: 0 0 0.25rem; font-size: 1.6rem; }
    h2 { margin: 1.6rem 0 0.45rem; font-size: 1.1rem; }
    .meta { margin: 0 0 1.4rem; font-size: 0.9rem; color: var(--muted); }
    ul { padding-left: 1.3rem; }
    .back { display: inline-block; margin-bottom: 1rem; font-size: 0.9rem; text-decoration: none; }
    .back:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <main>
    <a class="back" href="/">← Back to MCP Gateway</a>
    ${body}
  </main>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache" },
  });
}

export function renderPrivacyPage(): Response {
  return legalPage(
    "Privacy Policy",
    `<h1>Privacy Policy</h1>
    <p class="meta">Last updated: December 25, 2026</p>
    <p>MCP Gateway (<a href="https://mcpgw.n25tech.com">mcpgw.n25tech.com</a>) is a personal Model Context Protocol aggregator operated by <a href="https://n25tech.com" target="_blank" rel="noopener">n25tech</a>. It connects multiple remote MCP servers behind a single authenticated endpoint.</p>
    <h2>1. Information We Store</h2>
    <ul>
      <li><strong>Google Sign-In:</strong> Your Google account identifier, email address, display name, and avatar URL to authenticate your dashboard session.</li>
      <li><strong>Upstream MCP Configuration:</strong> Server names, URLs, enabled/disabled settings, cached tool schemas, and encrypted upstream credentials (AES-256-GCM at rest in Cloudflare D1).</li>
      <li><strong>Gateway Access Tokens &amp; OAuth 2.1:</strong> Only SHA-256 hashes of personal and OAuth access tokens, chosen scopes, and minimal tool invocation metadata (server slug, tool name, status, duration) for debugging. Tool arguments and payloads are not stored.</li>
    </ul>
    <h2>2. How We Use Your Data</h2>
    <ul>
      <li>To route MCP tool calls from your authorized AI assistants to your configured upstream MCP servers.</li>
      <li>We do not sell data, run third-party ads or trackers, or train AI models on your data.</li>
    </ul>
    <h2>3. Your Controls</h2>
    <ul>
      <li>You can disable or delete any upstream MCP server and revoke any AI assistant token immediately from the dashboard.</li>
      <li>For privacy inquiries or account deletion, email <a href="mailto:privacy@n25tech.com">privacy@n25tech.com</a>.</li>
    </ul>`,
  );
}

export function renderTermsPage(): Response {
  return legalPage(
    "Terms of Service",
    `<h1>Terms of Service</h1>
    <p class="meta">Last updated: December 25, 2026</p>
    <p>By using MCP Gateway (<a href="https://mcpgw.n25tech.com">mcpgw.n25tech.com</a>), operated by <a href="https://n25tech.com" target="_blank" rel="noopener">n25tech</a>, you agree to these terms.</p>
    <h2>1. Use of Service</h2>
    <p>MCP Gateway proxies Model Context Protocol requests to remote MCP servers that you explicitly configure and authorize. You are responsible for ensuring you have permission to connect and query each configured upstream server.</p>
    <h2>2. Security &amp; Tokens</h2>
    <ul>
      <li>Keep your Google account and gateway access tokens secure.</li>
      <li>Revoke tokens immediately if you suspect unauthorized access.</li>
    </ul>
    <h2>3. Availability</h2>
    <p>This service is provided "as is" without warranties of any kind. For support or security inquiries, contact <a href="mailto:admin@n25tech.com">admin@n25tech.com</a>.</p>`,
  );
}

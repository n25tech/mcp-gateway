import { escapeHtml } from "./crypto";

const SHARED_STYLES = `
  :root {
    --bg: #f4f6fa; --card: #ffffff; --text: #111827; --muted: #4b5563;
    --border: #d8e0ec; --accent: #2563eb;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b101b; --card: #121a2b; --text: #f3f6fc; --muted: #9aa9c4;
      --border: #24324d; --accent: #60a5fa;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; padding: 1.5rem;
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.55;
  }
  a { color: var(--accent); }
`;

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
    }
    h1 { margin: 0 0 0.25rem; font-size: 1.6rem; }
    h2 { margin: 1.6rem 0 0.45rem; font-size: 1.1rem; }
    .meta { margin: 0 0 1.4rem; font-size: 0.9rem; color: var(--muted); }
    ul { padding-left: 1.3rem; }
    .back { display: inline-block; margin-bottom: 1rem; font-size: 0.9rem; text-decoration: none; }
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
    <p>MCP Gateway (<a href="https://mcpgw.n25tech.com">mcpgw.n25tech.com</a>) is a personal Model Context Protocol aggregator operated by <a href="https://n25tech.com" target="_blank" rel="noopener">n25tech</a>. Authentication and OAuth 2.1 authorization are managed centrally by <a href="https://auth.n25tech.com">auth.n25tech.com</a>.</p>
    <h2>Information We Store</h2>
    <ul>
      <li><strong>Upstream MCP Configuration:</strong> Server names, URLs, enabled/disabled settings, cached tool schemas, and encrypted upstream credentials (AES-256-GCM at rest in Cloudflare D1).</li>
      <li><strong>Tool Call Logs:</strong> Minimal invocation metadata (server slug, tool name, status, duration) for debugging. Tool arguments and payloads are not stored.</li>
    </ul>
    <h2>Your Controls</h2>
    <p>Disable or delete any upstream server here, or revoke connected AI assistants anytime at <a href="https://auth.n25tech.com">auth.n25tech.com</a>. Contact <a href="mailto:privacy@n25tech.com">privacy@n25tech.com</a> for privacy inquiries.</p>`,
  );
}

export function renderTermsPage(): Response {
  return legalPage(
    "Terms of Service",
    `<h1>Terms of Service</h1>
    <p class="meta">Last updated: December 25, 2026</p>
    <p>By using MCP Gateway (<a href="https://mcpgw.n25tech.com">mcpgw.n25tech.com</a>), operated by <a href="https://n25tech.com" target="_blank" rel="noopener">n25tech</a>, you agree to these terms.</p>
    <p>MCP Gateway proxies Model Context Protocol requests to remote MCP servers you explicitly configure and authorize. This service is provided "as is" without warranties of any kind. Contact <a href="mailto:admin@n25tech.com">admin@n25tech.com</a> for support.</p>`,
  );
}

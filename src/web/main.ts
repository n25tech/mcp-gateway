import type {
  AuthUser,
  PublicToken,
  PublicUpstreamServer,
  RequestLogEntry,
  TokenScope,
  UpstreamAuthType,
} from "../shared/types";
import {
  createAccessToken,
  createServer,
  deleteServer,
  fetchAuthMe,
  fetchLogs,
  fetchServers,
  fetchTokens,
  logout,
  restoreDefaults,
  revokeAccessToken,
  startServerOAuth,
  syncServer,
  updateServer,
} from "./api";
import "./styles.css";

type TabId = "servers" | "connect" | "logs";

interface AppState {
  loading: boolean;
  authEnabled: boolean;
  user: AuthUser | null;
  tab: TabId;
  servers: PublicUpstreamServer[];
  tokens: PublicToken[];
  logs: RequestLogEntry[];
  expandedTools: Set<string>;
  busyServerIds: Set<string>;
  modal: null | { mode: "add" } | { mode: "edit"; server: PublicUpstreamServer };
  newTokenResult: { token: string; name: string } | null;
  toast: { message: string; kind: "info" | "success" | "error" } | null;
  theme: "dark" | "light";
}

const state: AppState = {
  loading: true,
  authEnabled: true,
  user: null,
  tab: "servers",
  servers: [],
  tokens: [],
  logs: [],
  expandedTools: new Set(),
  busyServerIds: new Set(),
  modal: null,
  newTokenResult: null,
  toast: null,
  theme:
    (localStorage.getItem("mcpgw_theme") as "dark" | "light" | null) ||
    (window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark"),
};

let toastTimer: number | undefined;

function applyTheme() {
  document.documentElement.dataset.theme = state.theme;
  localStorage.setItem("mcpgw_theme", state.theme);
}

function showToast(
  message: string,
  kind: "info" | "success" | "error" = "info",
) {
  state.toast = { message, kind };
  render();
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = null;
    render();
  }, 5000);
}

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDate(ts: number | null): string {
  if (!ts) return "Never";
  return new Date(ts).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function gatewayEndpointUrl(): string {
  return `${window.location.origin}/api/mcp`;
}

async function copyText(text: string, label = "Copied to clipboard") {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label, "success");
  } catch {
    showToast("Could not copy automatically — select and copy manually.", "error");
  }
}

async function loadDashboardData() {
  const [serversRes, tokensRes, logsRes] = await Promise.all([
    fetchServers(),
    fetchTokens(),
    fetchLogs(),
  ]);
  state.servers = serversRes.servers;
  state.tokens = tokensRes.tokens;
  state.logs = logsRes.logs;
}

async function init() {
  applyTheme();

  // Check URL flash params from OAuth flows
  const url = new URL(window.location.href);
  const connectedName = url.searchParams.get("oauth_connected");
  const oauthErr = url.searchParams.get("oauth_error");
  const authErr = url.searchParams.get("auth_error");
  if (connectedName || oauthErr || authErr) {
    url.searchParams.delete("oauth_connected");
    url.searchParams.delete("oauth_error");
    url.searchParams.delete("auth_error");
    window.history.replaceState({}, "", url.pathname + url.search);
  }

  try {
    const me = await fetchAuthMe();
    state.authEnabled = me.authEnabled;
    state.user = me.user;
    if (me.authenticated) {
      await loadDashboardData();
    }
  } catch (err) {
    showToast(
      err instanceof Error ? err.message : "Failed to initialize dashboard.",
      "error",
    );
  } finally {
    state.loading = false;
    render();
    if (connectedName) {
      showToast(`Connected ${connectedName} via OAuth and synced tools!`, "success");
    } else if (oauthErr) {
      showToast(`Upstream OAuth failed: ${oauthErr}`, "error");
    } else if (authErr) {
      showToast(`Sign-in error: ${authErr}`, "error");
    }
  }
}

function renderStatusPill(server: PublicUpstreamServer): string {
  if (!server.enabled) {
    return `<span class="pill pill-muted">Disabled</span>`;
  }
  const labels: Record<string, string> = {
    connected: "Connected",
    needs_auth: "Needs Auth",
    error: "Error",
    untested: "Untested",
  };
  return `<span class="pill pill-${esc(server.lastStatus)}">${esc(labels[server.lastStatus] || server.lastStatus)}</span>`;
}

function renderLanding(): string {
  const endpoint = gatewayEndpointUrl();
  return `
    <section class="hero">
      <h1>One MCP URL for all your AI tools.</h1>
      <p>
        Aggregate <strong>Minuet</strong>, <strong>Tonik</strong>, and any other remote Streamable HTTP MCP server
        behind a single authenticated endpoint. Configure your AI chat once — add, toggle, or reconnect upstreams anytime.
      </p>
      <div class="code-box">${esc(endpoint)}</div>
      <div class="hero-grid">
        <div class="hero-feat">
          <strong>Minuet &amp; Tonik Ready</strong>
          <span>Pre-configured by default with 1-click OAuth 2.1 connection or personal access tokens.</span>
        </div>
        <div class="hero-feat">
          <strong>OAuth 2.1 + Bearer Tokens</strong>
          <span>Works seamlessly with Claude, ChatGPT, Cursor, Claude Code, and Gemini CLI.</span>
        </div>
        <div class="hero-feat">
          <strong>Encrypted &amp; Namespaced</strong>
          <span>Upstream secrets are encrypted with AES-256-GCM at rest; tools are prefixed cleanly (<code>minuet__*</code>, <code>tonik__*</code>).</span>
        </div>
      </div>
      ${
        state.authEnabled
          ? `<a class="btn btn-primary" href="/api/auth/google/start">Sign in with Google</a>`
          : `<p class="server-error">Google Sign-In is not configured on this deployment yet. Set <code>GOOGLE_CLIENT_ID</code> and <code>GOOGLE_CLIENT_SECRET</code> secrets in Cloudflare.</p>`
      }
    </section>
  `;
}

function renderServersTab(): string {
  const hasMinuet = state.servers.some((s) => s.slug === "minuet");
  const hasTonik = state.servers.some((s) => s.slug === "tonik");
  const missingDefaults = !hasMinuet || !hasTonik;

  const cards = state.servers
    .map((s) => {
      const busy = state.busyServerIds.has(s.id);
      const expanded = state.expandedTools.has(s.id);
      const disabledSet = new Set(s.disabledTools);
      const activeToolCount = s.tools.filter((t) => !disabledSet.has(t.name)).length;

      const toolsDrawer = expanded
        ? `
          <div class="tools-drawer">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
              <strong>Discovered Tools (${activeToolCount}/${s.tools.length} active)</strong>
              <span style="font-size:0.78rem;color:var(--text-dim);">Uncheck any tool to hide it from AI assistants.</span>
            </div>
            ${
              s.tools.length === 0
                ? `<p style="margin:0.5rem 0 0;font-size:0.84rem;color:var(--text-dim);">No tools cached yet. ${
                    s.authType === "oauth" && !s.oauthConnected
                      ? `Click <strong>Connect with OAuth</strong> first.`
                      : `Click <strong>Sync Tools</strong> to discover tools from this server.`
                  }</p>`
                : `<div class="tools-grid">
                    ${s.tools
                      .map((t) => {
                        const isDisabled = disabledSet.has(t.name);
                        const ro = t.annotations?.readOnlyHint === true;
                        return `
                          <label class="tool-item ${isDisabled ? "muted" : ""}">
                            <input type="checkbox" data-toggle-tool="${esc(s.id)}" data-tool-name="${esc(t.name)}" ${isDisabled ? "" : "checked"} />
                            <div>
                              <div class="tool-name">${esc(s.slug)}__${esc(t.name)}</div>
                              <div style="margin-top:0.15rem;">
                                <span class="pill ${ro ? "pill-connected" : "pill-needs_auth"}" style="font-size:0.68rem;padding:0.08rem 0.4rem;">
                                  ${ro ? "read-only" : "write"}
                                </span>
                              </div>
                              ${t.description ? `<div class="tool-desc">${esc(t.description)}</div>` : ""}
                            </div>
                          </label>
                        `;
                      })
                      .join("")}
                  </div>`
            }
          </div>
        `
        : "";

      return `
        <article class="card server-card ${s.enabled ? "" : "disabled"}">
          <div class="server-top">
            <div>
              <div class="server-title-row">
                <h3 class="server-title">${esc(s.name)}</h3>
                <span class="slug-badge">${esc(s.slug)}__*</span>
                ${renderStatusPill(s)}
                ${s.isDefault ? `<span class="pill pill-muted">Default</span>` : ""}
              </div>
              <div class="server-url">${esc(s.url)}</div>
              ${s.description ? `<p class="server-desc">${esc(s.description)}</p>` : ""}
              <div class="server-meta">
                <span>Auth: <strong>${esc(s.authType)}</strong>${s.credentialHint ? ` (${esc(s.credentialHint)})` : ""}</span>
                <span>Tools: <strong>${activeToolCount}</strong>${s.disabledTools.length ? ` (${s.disabledTools.length} muted)` : ""}</span>
                <span>Synced: ${esc(formatDate(s.lastSyncedAt))}</span>
              </div>
            </div>
            <label class="switch" title="Enable or disable this MCP server">
              <input type="checkbox" data-toggle-server="${esc(s.id)}" ${s.enabled ? "checked" : ""} ${busy ? "disabled" : ""} />
              <span>${s.enabled ? "Enabled" : "Disabled"}</span>
            </label>
          </div>
          ${s.lastError ? `<div class="server-error">${esc(s.lastError)}</div>` : ""}
          <div class="server-actions">
            ${
              s.authType === "oauth"
                ? `<button class="btn btn-sm ${s.oauthConnected ? "" : "btn-primary"}" data-oauth-server="${esc(s.id)}" ${busy ? "disabled" : ""}>
                     ${s.oauthConnected ? "Reconnect OAuth" : "Connect with OAuth"}
                   </button>`
                : ""
            }
            <button class="btn btn-sm" data-sync-server="${esc(s.id)}" ${busy ? "disabled" : ""}>
              ${busy ? "Syncing…" : "Sync Tools"}
            </button>
            <button class="btn btn-sm" data-expand-tools="${esc(s.id)}">
              ${expanded ? "Hide Tools" : `Tools (${s.tools.length})`}
            </button>
            <button class="btn btn-sm" data-edit-server="${esc(s.id)}">Edit / Auth</button>
            <button class="btn btn-sm btn-danger" data-delete-server="${esc(s.id)}" ${busy ? "disabled" : ""}>Delete</button>
          </div>
          ${toolsDrawer}
        </article>
      `;
    })
    .join("");

  return `
    <div class="section-head">
      <h2>Configured Upstream MCP Servers</h2>
      <div class="section-actions">
        ${
          missingDefaults
            ? `<button class="btn btn-sm" id="btn-restore-defaults">Restore Minuet / Tonik</button>`
            : ""
        }
        <button class="btn btn-sm" id="btn-sync-all">Sync All Enabled</button>
        <button class="btn btn-primary btn-sm" id="btn-add-server">+ Add MCP Server</button>
      </div>
    </div>
    <div class="server-list">
      ${
        cards ||
        `<div class="card"><p style="margin:0;color:var(--text-muted);">No upstream MCP servers configured. Click <strong>+ Add MCP Server</strong> or <strong>Restore Minuet / Tonik</strong>.</p></div>`
      }
    </div>
  `;
}

function renderConnectTab(): string {
  const endpoint = gatewayEndpointUrl();
  const tokenRows = state.tokens
    .map(
      (t) => `
      <tr>
        <td><strong>${esc(t.name)}</strong></td>
        <td>${t.scopes.includes("write") ? "All tools (read &amp; write)" : "Read-only"}</td>
        <td>${esc(formatDate(t.lastUsedAt))}</td>
        <td>${t.expiresAt ? esc(formatDate(t.expiresAt)) : "Never"}</td>
        <td>
          <button class="btn btn-sm btn-danger" data-revoke-token="${esc(t.id)}">Revoke</button>
        </td>
      </tr>
    `,
    )
    .join("");

  return `
    <div class="server-list">
      <section class="card">
        <h2 style="margin:0 0 0.45rem;font-size:1.05rem;">Option 1: Connect via OAuth 2.1 (Recommended)</h2>
        <p style="margin:0 0 0.85rem;font-size:0.88rem;color:var(--text-muted);">
          Paste this single MCP Server URL into <strong>Claude.ai</strong>, <strong>Claude Desktop</strong>, <strong>ChatGPT</strong>, <strong>Cursor</strong>, or <strong>Gemini CLI</strong>.
          Your client will discover OAuth 2.1 automatically and prompt you to authorize access.
        </p>
        <div style="display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;">
          <div class="code-box" style="flex:1;min-width:240px;">${esc(endpoint)}</div>
          <button class="btn btn-primary" data-copy="${esc(endpoint)}" data-copy-label="Gateway URL copied!">Copy URL</button>
        </div>
      </section>

      <section class="card">
        <h2 style="margin:0 0 0.45rem;font-size:1.05rem;">Option 2: Personal Access Token</h2>
        <p style="margin:0 0 1rem;font-size:0.88rem;color:var(--text-muted);">
          For CLI tools or custom AI chats that prefer a static <code>Authorization: Bearer mgw_...</code> header or <code>?token=mgw_...</code> query parameter.
        </p>
        <form id="form-create-token">
          <div class="form-row">
            <div class="field">
              <label for="token-name">Token Name</label>
              <input id="token-name" name="name" required maxlength="60" placeholder="e.g. Claude Code Laptop" />
            </div>
            <div class="field">
              <label for="token-level">Access Level</label>
              <select id="token-level" name="level">
                <option value="write">All tools (read &amp; write)</option>
                <option value="read">Read-only tools only</option>
              </select>
            </div>
          </div>
          <div class="form-row">
            <div class="field">
              <label for="token-expiry">Expiration</label>
              <select id="token-expiry" name="expiresInDays">
                <option value="90">90 days</option>
                <option value="30">30 days</option>
                <option value="365">1 year</option>
                <option value="0">No expiration</option>
              </select>
            </div>
            <div class="field" style="justify-content:flex-end;">
              <button type="submit" class="btn btn-primary">Create Access Token</button>
            </div>
          </div>
        </form>

        ${
          state.newTokenResult
            ? `
            <div class="token-reveal">
              <strong>Token created for "${esc(state.newTokenResult.name)}" — copy it now (shown only once):</strong>
              <div class="code-box" style="margin:0.55rem 0;">${esc(state.newTokenResult.token)}</div>
              <div style="display:flex;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.65rem;">
                <button class="btn btn-sm btn-primary" data-copy="${esc(state.newTokenResult.token)}" data-copy-label="Access token copied!">Copy Token</button>
                <button class="btn btn-sm" data-copy="${esc(`claude mcp add --transport http mcpgw ${endpoint} --header "Authorization: Bearer ${state.newTokenResult.token}"`)}" data-copy-label="Claude Code command copied!">Copy Claude Code CLI</button>
                <button class="btn btn-sm" data-copy="${esc(`${endpoint}?token=${state.newTokenResult.token}`)}" data-copy-label="Tokenized URL copied!">Copy URL with ?token=</button>
              </div>
              <div class="code-box">claude mcp add --transport http mcpgw ${esc(endpoint)} --header "Authorization: Bearer ${esc(state.newTokenResult.token)}"</div>
            </div>
          `
            : ""
        }
      </section>

      <section class="card">
        <h2 style="margin:0 0 0.75rem;font-size:1.05rem;">Active Tokens &amp; Connected Assistants</h2>
        ${
          state.tokens.length === 0
            ? `<p style="margin:0;font-size:0.88rem;color:var(--text-dim);">No active tokens yet.</p>`
            : `<div style="overflow-x:auto;">
                 <table class="list-table">
                   <thead>
                     <tr>
                       <th>Name</th>
                       <th>Access</th>
                       <th>Last Used</th>
                       <th>Expires</th>
                       <th></th>
                     </tr>
                   </thead>
                   <tbody>${tokenRows}</tbody>
                 </table>
               </div>`
        }
      </section>
    </div>
  `;
}

function renderLogsTab(): string {
  const rows = state.logs
    .map(
      (log) => `
      <tr>
        <td><code>${esc(log.serverSlug)}__${esc(log.toolName)}</code></td>
        <td>${esc(log.actor)}</td>
        <td><span class="pill ${log.status === "ok" ? "pill-connected" : "pill-error"}">${esc(log.status)}</span></td>
        <td>${log.durationMs} ms</td>
        <td>${esc(formatDate(log.createdAt))}</td>
        <td style="color:var(--rose);font-size:0.8rem;">${esc(log.errorMessage || "")}</td>
      </tr>
    `,
    )
    .join("");

  return `
    <div class="section-head">
      <h2>Recent Gateway Tool Calls</h2>
      <button class="btn btn-sm" id="btn-refresh-logs">Refresh</button>
    </div>
    <div class="card">
      ${
        state.logs.length === 0
          ? `<p style="margin:0;font-size:0.88rem;color:var(--text-dim);">No tool calls logged yet. Connect an AI assistant to <code>${esc(gatewayEndpointUrl())}</code> and invoke any tool.</p>`
          : `<div style="overflow-x:auto;">
               <table class="list-table">
                 <thead>
                   <tr>
                     <th>Tool</th>
                     <th>Client</th>
                     <th>Status</th>
                     <th>Latency</th>
                     <th>Time</th>
                     <th>Error</th>
                   </tr>
                 </thead>
                 <tbody>${rows}</tbody>
               </table>
             </div>`
      }
    </div>
  `;
}

function renderServerModal(): string {
  if (!state.modal) return "";
  const s = state.modal.mode === "edit" ? state.modal.server : null;
  const isEdit = Boolean(s);
  const authType: UpstreamAuthType = s?.authType ?? "oauth";

  return `
    <div class="modal-backdrop" id="modal-backdrop">
      <div class="modal" role="dialog" aria-modal="true">
        <h3>${isEdit ? `Edit ${esc(s!.name)}` : "Add Upstream MCP Server"}</h3>
        <form id="form-server">
          <div class="form-row">
            <div class="field">
              <label for="srv-name">Display Name</label>
              <input id="srv-name" name="name" required maxlength="60" value="${esc(s?.name || "")}" placeholder="e.g. GitHub or Linear" />
            </div>
            <div class="field">
              <label for="srv-slug">Tool Prefix Slug</label>
              <input id="srv-slug" name="slug" maxlength="20" pattern="[a-z0-9][a-z0-9_-]{0,19}" value="${esc(s?.slug || "")}" placeholder="e.g. github" />
              <small>Tools become <code>slug__tool_name</code></small>
            </div>
          </div>

          <div class="field">
            <label for="srv-url">MCP Server URL (Streamable HTTP)</label>
            <input id="srv-url" name="url" type="url" required value="${esc(s?.url || "")}" placeholder="https://example.com/api/mcp" />
          </div>

          <div class="field">
            <label for="srv-desc">Description (optional)</label>
            <input id="srv-desc" name="description" maxlength="200" value="${esc(s?.description || "")}" placeholder="Short summary shown to the AI" />
          </div>

          <div class="field">
            <label for="srv-auth-type">Authentication Method</label>
            <select id="srv-auth-type" name="authType">
              <option value="oauth" ${authType === "oauth" ? "selected" : ""}>OAuth 2.1 (Auto-discover + 1-click Connect)</option>
              <option value="bearer" ${authType === "bearer" ? "selected" : ""}>Bearer Token (Authorization: Bearer ...)</option>
              <option value="headers" ${authType === "headers" ? "selected" : ""}>Custom HTTP Headers (JSON)</option>
              <option value="none" ${authType === "none" ? "selected" : ""}>No Authentication (Public MCP)</option>
            </select>
          </div>

          <div id="auth-fields-bearer" class="field" style="${authType === "bearer" ? "" : "display:none;"}">
            <label for="srv-bearer">Bearer Token ${s?.hasCredentials && s.authType === "bearer" ? "(leave blank to keep existing)" : ""}</label>
            <input id="srv-bearer" name="bearerToken" type="password" autocomplete="off" placeholder="mnt_... / tnk_... / API token" />
          </div>

          <div id="auth-fields-headers" class="field" style="${authType === "headers" ? "" : "display:none;"}">
            <label for="srv-headers">Custom Headers JSON ${s?.hasCredentials && s.authType === "headers" ? "(leave blank to keep existing)" : ""}</label>
            <textarea id="srv-headers" name="headers" placeholder='{"X-API-Key": "your-secret"}'></textarea>
          </div>

          <div id="auth-fields-oauth" style="${authType === "oauth" ? "" : "display:none;"}">
            <div class="form-row">
              <div class="field">
                <label for="srv-oauth-cid">OAuth Client ID (optional)</label>
                <input id="srv-oauth-cid" name="oauthClientId" value="${esc(s?.oauthClientId || "")}" placeholder="Leave blank for auto DCR" />
                <small>Auto-registered for Minuet, Tonik &amp; RFC 7591 MCPs</small>
              </div>
              <div class="field">
                <label for="srv-oauth-csec">OAuth Client Secret (optional)</label>
                <input id="srv-oauth-csec" name="oauthClientSecret" type="password" autocomplete="off" placeholder="Only if required" />
              </div>
            </div>
          </div>

          ${
            isEdit && s!.hasCredentials
              ? `<label style="display:flex;align-items:center;gap:0.45rem;font-size:0.84rem;color:var(--rose);margin-top:0.25rem;cursor:pointer;">
                   <input type="checkbox" name="clearCredentials" value="1" />
                   <span>Clear stored credentials / disconnect OAuth</span>
                 </label>`
              : ""
          }

          <div class="modal-actions">
            <button type="button" class="btn" id="btn-cancel-modal">Cancel</button>
            <button type="submit" class="btn btn-primary">${isEdit ? "Save Changes" : "Add Server"}</button>
          </div>
        </form>
      </div>
    </div>
  `;
}

function renderDashboard(): string {
  const enabledCount = state.servers.filter((s) => s.enabled).length;
  const connectedCount = state.servers.filter(
    (s) => s.enabled && s.lastStatus === "connected",
  ).length;
  const totalTools = state.servers
    .filter((s) => s.enabled)
    .reduce(
      (sum, s) =>
        sum +
        s.tools.filter((t) => !s.disabledTools.includes(t.name)).length,
      1, // +1 for built-in gateway__list_servers
    );
  const endpoint = gatewayEndpointUrl();

  return `
    <section class="endpoint-banner">
      <div>
        <div class="endpoint-label">Single MCP Gateway Endpoint</div>
        <div class="endpoint-url">${esc(endpoint)}</div>
      </div>
      <div class="stats-row">
        <div class="stat">
          <span class="stat-val">${connectedCount}/${enabledCount}</span>
          <span class="stat-lbl">Upstreams Ready</span>
        </div>
        <div class="stat">
          <span class="stat-val">${totalTools}</span>
          <span class="stat-lbl">Active Tools</span>
        </div>
        <button class="btn btn-primary btn-sm" data-copy="${esc(endpoint)}" data-copy-label="Gateway URL copied!">Copy MCP URL</button>
      </div>
    </section>

    <nav class="tabs">
      <button class="tab ${state.tab === "servers" ? "active" : ""}" data-tab="servers">
        MCP Servers (${state.servers.length})
      </button>
      <button class="tab ${state.tab === "connect" ? "active" : ""}" data-tab="connect">
        Connect AI &amp; Tokens (${state.tokens.length})
      </button>
      <button class="tab ${state.tab === "logs" ? "active" : ""}" data-tab="logs">
        Activity Log (${state.logs.length})
      </button>
    </nav>

    ${
      state.tab === "servers"
        ? renderServersTab()
        : state.tab === "connect"
          ? renderConnectTab()
          : renderLogsTab()
    }
    ${renderServerModal()}
  `;
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;

  root.innerHTML = `
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <img src="/icon.svg" alt="" />
          <div>
            <p class="brand-title">MCP Gateway</p>
            <p class="brand-sub">mcpgw.n25tech.com</p>
          </div>
        </div>
        <div class="topbar-right">
          <button class="btn btn-sm" id="btn-theme">${state.theme === "dark" ? "Light" : "Dark"}</button>
          ${
            state.user
              ? `
              <span class="user-pill">
                ${state.user.avatarUrl ? `<img src="${esc(state.user.avatarUrl)}" alt="" referrerpolicy="no-referrer" />` : ""}
                <span>${esc(state.user.email)}</span>
              </span>
              <button class="btn btn-sm" id="btn-logout">Sign out</button>
            `
              : ""
          }
        </div>
      </header>

      <main>
        ${
          state.loading
            ? `<div class="card"><p style="margin:0;color:var(--text-muted);">Loading MCP Gateway…</p></div>`
            : state.user
              ? renderDashboard()
              : renderLanding()
        }
      </main>

      <footer class="footer">
        <span>MCP Gateway · Unified Model Context Protocol Router</span>
        <span><a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></span>
      </footer>
    </div>
    ${
      state.toast
        ? `<div class="toast ${esc(state.toast.kind)}">${esc(state.toast.message)}</div>`
        : ""
    }
  `;

  bindEvents();
}

function bindEvents() {
  document.getElementById("btn-theme")?.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
    render();
  });

  document.getElementById("btn-logout")?.addEventListener("click", async () => {
    await logout();
    state.user = null;
    state.servers = [];
    state.tokens = [];
    state.logs = [];
    render();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = btn.dataset.tab as TabId;
      render();
    });
  });

  document.querySelectorAll<HTMLElement>("[data-copy]").forEach((el) => {
    el.addEventListener("click", () => {
      copyText(el.dataset.copy || "", el.dataset.copyLabel || "Copied!");
    });
  });

  document.getElementById("btn-add-server")?.addEventListener("click", () => {
    state.modal = { mode: "add" };
    render();
  });

  document
    .getElementById("btn-restore-defaults")
    ?.addEventListener("click", async () => {
      try {
        const res = await restoreDefaults();
        state.servers = res.servers;
        showToast(
          res.added > 0
            ? `Restored ${res.added} default server(s).`
            : "Default servers are already present.",
          "success",
        );
      } catch (err) {
        showToast(
          err instanceof Error ? err.message : "Failed to restore defaults.",
          "error",
        );
      }
    });

  document
    .getElementById("btn-sync-all")
    ?.addEventListener("click", async () => {
      const targets = state.servers.filter((s) => s.enabled);
      if (!targets.length) {
        showToast("No enabled servers to sync.", "info");
        return;
      }
      for (const s of targets) state.busyServerIds.add(s.id);
      render();
      let okCount = 0;
      await Promise.all(
        targets.map(async (s) => {
          try {
            const res = await syncServer(s.id);
            if (res.ok) okCount++;
            if (res.server) {
              state.servers = state.servers.map((item) =>
                item.id === s.id ? res.server! : item,
              );
            }
          } finally {
            state.busyServerIds.delete(s.id);
          }
        }),
      );
      showToast(
        `Synced ${okCount}/${targets.length} enabled MCP servers.`,
        okCount === targets.length ? "success" : "info",
      );
    });

  document
    .querySelectorAll<HTMLInputElement>("[data-toggle-server]")
    .forEach((input) => {
      input.addEventListener("change", async () => {
        const id = input.dataset.toggleServer!;
        state.busyServerIds.add(id);
        render();
        try {
          const res = await updateServer(id, { enabled: input.checked });
          state.servers = state.servers.map((s) =>
            s.id === id ? res.server : s,
          );
          showToast(
            `${res.server.name} ${res.server.enabled ? "enabled" : "disabled"}.`,
            "success",
          );
        } catch (err) {
          showToast(
            err instanceof Error ? err.message : "Failed to update server.",
            "error",
          );
        } finally {
          state.busyServerIds.delete(id);
          render();
        }
      });
    });

  document
    .querySelectorAll<HTMLButtonElement>("[data-oauth-server]")
    .forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.oauthServer!;
        state.busyServerIds.add(id);
        render();
        try {
          const { authorizeUrl } = await startServerOAuth(id);
          window.location.href = authorizeUrl;
        } catch (err) {
          state.busyServerIds.delete(id);
          showToast(
            err instanceof Error
              ? err.message
              : "Could not start upstream OAuth.",
            "error",
          );
        }
      });
    });

  document
    .querySelectorAll<HTMLButtonElement>("[data-sync-server]")
    .forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.syncServer!;
        state.busyServerIds.add(id);
        render();
        try {
          const res = await syncServer(id);
          if (res.server) {
            state.servers = state.servers.map((s) =>
              s.id === id ? res.server! : s,
            );
          }
          if (res.ok) {
            showToast(
              `Synced ${res.server?.name}: ${res.server?.tools.length ?? 0} tool(s) discovered.`,
              "success",
            );
          } else {
            showToast(res.error || "Sync failed.", "error");
          }
        } catch (err) {
          showToast(
            err instanceof Error ? err.message : "Sync failed.",
            "error",
          );
        } finally {
          state.busyServerIds.delete(id);
          render();
        }
      });
    });

  document
    .querySelectorAll<HTMLButtonElement>("[data-expand-tools]")
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.expandTools!;
        if (state.expandedTools.has(id)) state.expandedTools.delete(id);
        else state.expandedTools.add(id);
        render();
      });
    });

  document
    .querySelectorAll<HTMLInputElement>("[data-toggle-tool]")
    .forEach((chk) => {
      chk.addEventListener("change", async () => {
        const serverId = chk.dataset.toggleTool!;
        const toolName = chk.dataset.toolName!;
        const server = state.servers.find((s) => s.id === serverId);
        if (!server) return;
        const nextDisabled = new Set(server.disabledTools);
        if (chk.checked) nextDisabled.delete(toolName);
        else nextDisabled.add(toolName);
        try {
          const res = await updateServer(serverId, {
            disabledTools: [...nextDisabled],
          });
          state.servers = state.servers.map((s) =>
            s.id === serverId ? res.server : s,
          );
          render();
        } catch (err) {
          showToast(
            err instanceof Error ? err.message : "Could not update tool filter.",
            "error",
          );
        }
      });
    });

  document
    .querySelectorAll<HTMLButtonElement>("[data-edit-server]")
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const server = state.servers.find(
          (s) => s.id === btn.dataset.editServer,
        );
        if (server) {
          state.modal = { mode: "edit", server };
          render();
        }
      });
    });

  document
    .querySelectorAll<HTMLButtonElement>("[data-delete-server]")
    .forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.deleteServer!;
        const server = state.servers.find((s) => s.id === id);
        if (!server) return;
        if (!window.confirm(`Remove "${server.name}" from MCP Gateway?`)) {
          return;
        }
        try {
          await deleteServer(id);
          state.servers = state.servers.filter((s) => s.id !== id);
          showToast(`Removed ${server.name}.`, "success");
        } catch (err) {
          showToast(
            err instanceof Error ? err.message : "Could not remove server.",
            "error",
          );
        }
      });
    });

  // Modal events
  document
    .getElementById("btn-cancel-modal")
    ?.addEventListener("click", () => {
      state.modal = null;
      render();
    });

  document
    .getElementById("modal-backdrop")
    ?.addEventListener("click", (e) => {
      if (e.target === e.currentTarget) {
        state.modal = null;
        render();
      }
    });

  const authSelect = document.getElementById(
    "srv-auth-type",
  ) as HTMLSelectElement | null;
  authSelect?.addEventListener("change", () => {
    const val = authSelect.value;
    const toggle = (id: string, show: boolean) => {
      const el = document.getElementById(id);
      if (el) el.style.display = show ? "" : "none";
    };
    toggle("auth-fields-bearer", val === "bearer");
    toggle("auth-fields-headers", val === "headers");
    toggle("auth-fields-oauth", val === "oauth");
  });

  document
    .getElementById("form-server")
    ?.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.modal) return;
      const form = new FormData(e.currentTarget as HTMLFormElement);
      const authType = String(form.get("authType") || "oauth") as UpstreamAuthType;
      const name = String(form.get("name") || "").trim();
      const slug = String(form.get("slug") || "").trim();
      const url = String(form.get("url") || "").trim();
      const description = String(form.get("description") || "").trim();
      const bearerToken = String(form.get("bearerToken") || "").trim();
      const headersRaw = String(form.get("headers") || "").trim();
      const oauthClientId = String(form.get("oauthClientId") || "").trim();
      const oauthClientSecret = String(
        form.get("oauthClientSecret") || "",
      ).trim();
      const clearCredentials = form.get("clearCredentials") === "1";

      let headers: Record<string, string> | undefined;
      if (authType === "headers" && headersRaw) {
        try {
          headers = JSON.parse(headersRaw) as Record<string, string>;
        } catch {
          showToast("Custom headers must be valid JSON.", "error");
          return;
        }
      }

      try {
        if (state.modal.mode === "add") {
          const res = await createServer({
            name,
            slug: slug || undefined,
            description,
            url,
            authType,
            bearerToken: authType === "bearer" && bearerToken ? bearerToken : undefined,
            headers,
            oauthClientId: authType === "oauth" && oauthClientId ? oauthClientId : undefined,
            oauthClientSecret:
              authType === "oauth" && oauthClientSecret
                ? oauthClientSecret
                : undefined,
          });
          state.servers = [...state.servers, res.server];
          state.modal = null;
          showToast(`Added ${res.server.name}.`, "success");
        } else {
          const id = state.modal.server.id;
          const res = await updateServer(id, {
            name,
            slug: slug || undefined,
            description,
            url,
            authType,
            bearerToken: authType === "bearer" && bearerToken ? bearerToken : undefined,
            headers,
            oauthClientId:
              authType === "oauth" ? oauthClientId || null : undefined,
            oauthClientSecret:
              authType === "oauth" && oauthClientSecret
                ? oauthClientSecret
                : undefined,
            clearCredentials,
          });
          state.servers = state.servers.map((s) =>
            s.id === id ? res.server : s,
          );
          state.modal = null;
          showToast(`Saved ${res.server.name}.`, "success");
        }
      } catch (err) {
        showToast(
          err instanceof Error ? err.message : "Could not save server.",
          "error",
        );
      }
    });

  // Tokens form
  document
    .getElementById("form-create-token")
    ?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = new FormData(e.currentTarget as HTMLFormElement);
      const name = String(form.get("name") || "").trim();
      const level = String(form.get("level") || "write");
      const expiresInDays = Number(form.get("expiresInDays") || "90");
      const scopes: TokenScope[] =
        level === "read" ? ["read"] : ["read", "write"];

      try {
        const created = await createAccessToken({
          name,
          scopes,
          expiresInDays,
        });
        state.newTokenResult = { token: created.token, name: created.name };
        state.tokens = [created, ...state.tokens];
        showToast("Access token created!", "success");
      } catch (err) {
        showToast(
          err instanceof Error ? err.message : "Could not create token.",
          "error",
        );
      }
    });

  document
    .querySelectorAll<HTMLButtonElement>("[data-revoke-token]")
    .forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.revokeToken!;
        try {
          await revokeAccessToken(id);
          state.tokens = state.tokens.filter((t) => t.id !== id);
          showToast("Token revoked.", "success");
        } catch (err) {
          showToast(
            err instanceof Error ? err.message : "Could not revoke token.",
            "error",
          );
        }
      });
    });

  document
    .getElementById("btn-refresh-logs")
    ?.addEventListener("click", async () => {
      try {
        const res = await fetchLogs();
        state.logs = res.logs;
        render();
      } catch (err) {
        showToast(
          err instanceof Error ? err.message : "Could not refresh logs.",
          "error",
        );
      }
    });
}

init();

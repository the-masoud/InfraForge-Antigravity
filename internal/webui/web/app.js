const state = {
  servers: [], status: null, audit: [], monitors: [], jobs: [], approvals: [],
  actor: null, editing: null, query: "",
  details: { server: null, tab: "overview", status: null, services: null, failedServices: null, logs: null, history: null, intelligence: null, serviceInventory: null, packages: null, reasoning: null, metricsRange: "24h", historyTable: false, historyRequest: null },
  administration: { tab: "users", data: null }
};
const $ = (selector) => document.querySelector(selector);
const list = $("#server-list");
const empty = $("#empty-state");
const dialog = $("#server-dialog");
const form = $("#server-form");
const toast = $("#toast");
const detailsDialog = $("#server-details-dialog");
const detailsContent = $("#details-content");
const administrationDialog = $("#administration-dialog");
const administrationContent = $("#administration-content");

function clearLoginSecrets() {
  const loginForm = $("#login-form");
  loginForm.elements.password.value = "";
}

function clearServerSecrets() {
  form.elements.password.value = "";
  form.elements.privateKey.value = "";
  form.elements.keyPassphrase.value = "";
}

async function api(path, options = {}) {
  const headers = { Accept: "application/json", "X-InfraForge-Request": "1", ...(options.headers || {}) };
  const csrf = document.cookie.split("; ").find(item => item.startsWith("infraforge_csrf="))?.split("=")[1];
  if (csrf) headers["X-CSRF-Token"] = decodeURIComponent(csrf);
  if (options.body) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { ...options, headers });
  if (response.status === 204) return null;
  let body;
  try { body = await response.json(); } catch { body = {}; }
  if (!response.ok) {
    const error = new Error(body.error || `Request failed (${response.status})`);
    error.status = response.status;
    error.code = body.code;
    throw error;
  }
  return body;
}

function can(permission) {
  return Boolean(state.actor?.permissions?.["*"] || state.actor?.permissions?.[permission]);
}

function showApplication(actor) {
  state.actor = actor;
  $("#auth-shell").hidden = true;
  $("#application").hidden = false;
  const label = document.querySelector(".service-state span:nth-child(2)");
  if (label) label.textContent = actor.username || actor.type;
  if (!$("#logout-button")) {
    const button = document.createElement("button");
    button.id = "logout-button";
    button.className = "button button-quiet logout-button";
    button.textContent = "Log out";
    document.querySelector(".service-state").append(button);
    button.addEventListener("click", logoutSession);
  }
}

function showLogin() {
  state.actor = null;
  $("#application").hidden = true;
  $("#auth-shell").hidden = false;
  $("#login-form").hidden = false;
  $("#login-form").elements.username.focus();
}

async function login(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const errorBox = $("#login-error");
  errorBox.hidden = true;
  const username = form.elements.username.value;
  const password = form.elements.password.value;
  try {
    const result = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username,
        password,
        totp: ""
      })
    });
    clearLoginSecrets();
    if (result.mfaEnrollmentNeeded) throw new Error("MFA is enabled for this account; disable it with the admin CLI.");
    showApplication(result.user);
    await load();
  } catch (error) {
    clearLoginSecrets();
    errorBox.textContent = error.message;
    errorBox.hidden = false;
  }
}

async function logoutSession() {
  try { await api("/api/auth/logout", { method: "POST", body: "{}" }); } catch {}
  clearLoginSecrets();
  clearServerSecrets();
  location.reload();
}

function escapeHTML(value = "") {
  return String(value).replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" })[char]);
}

function initials(name) {
  return name.split(/\s+/).filter(Boolean).slice(0, 2).map(part => part[0]).join("").toUpperCase() || "SV";
}

function relativeTime(value) {
  if (!value || value.startsWith("0001-")) return "Never checked";
  const seconds = Math.max(0, Math.round((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function formatBytes(value) {
  const bytes = Number(value || 0);
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / (1024 ** index)).toFixed(index ? 1 : 0)} ${units[index]}`;
}

function formatDate(value) {
  if (!value || String(value).startsWith("0001-")) return "Never";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

function detailError(error) {
  const code = escapeHTML(error.code || "request_failed");
  const message = escapeHTML(error.message || "The request failed.");
  let title = "Could not load this section";
  if (error.status === 403) title = "Permission denied";
  if (error.status === 504 || error.code === "ssh_timeout") title = "SSH request timed out";
  if (error.code === "ssh_observability_failed") title = "SSH observability error";
  return `<div class="details-state error-state"><strong>${title}</strong><p>${message}</p><code>${code}</code></div>`;
}

function renderStatus() {
  const counts = state.status?.servers || {};
  $("#stat-total").textContent = counts.total ?? 0;
  $("#stat-online").textContent = counts.online ?? 0;
  $("#stat-offline").textContent = counts.offline ?? 0;
  $("#stat-unknown").textContent = counts.unknown ?? 0;
  $("#version").textContent = `v${state.status?.version || "dev"}`;
  $("#mcp-endpoint").textContent = `${location.origin}${state.status?.mcpEndpoint || "/mcp"}`;
}

function renderServers() {
  const query = state.query.toLowerCase();
  const servers = state.servers.filter(server =>
    [server.name, server.host, server.username, server.tags].join(" ").toLowerCase().includes(query)
  );
  empty.hidden = state.servers.length !== 0 || query !== "";
  if (!servers.length) {
    list.innerHTML = query && state.servers.length ? `<div class="empty-state"><h3>No matching servers</h3><p>Try a different name, address, username, or tag.</p></div>` : "";
    return;
  }
  list.innerHTML = servers.map(server => {
    const status = server.enabled ? (server.lastStatus || "unknown") : "disabled";
    const tags = (server.tags || "").split(",").map(tag => tag.trim()).filter(Boolean).slice(0, 3);
    return `<article class="server-row" data-id="${server.id}">
      <div class="server-primary">
        <span class="server-avatar">${escapeHTML(initials(server.name))}</span>
        <div><div class="server-name">${escapeHTML(server.name)}</div><div class="server-user">${escapeHTML(server.username)} · ${server.authType === "private_key" ? "SSH key" : "password"}</div></div>
      </div>
      <div class="server-address"><code>${escapeHTML(server.host)}:${server.port}</code><div>${escapeHTML(server.notes || "No notes")}</div></div>
      <div class="status-badge status-${escapeHTML(status)}"><span class="status-dot"></span>${escapeHTML(status)}</div>
      <div><div class="tags">${tags.map(tag => `<span class="tag">${escapeHTML(tag)}</span>`).join("") || `<span class="subtle">No tags</span>`}</div><div class="last-check">${relativeTime(server.lastCheckedAt)}</div></div>
      <div class="row-actions">
        <button class="icon-button" data-action="details" title="Open server details">Details</button>
        <button class="icon-button check-button" data-action="check" title="Run health check">Check</button>
        <button class="icon-button" data-action="edit" title="Edit server">✎</button>
        <button class="icon-button" data-action="delete" title="Delete server">×</button>
      </div>
    </article>`;
  }).join("");
}

function renderAudit() {
  const target = $("#audit-list");
  if (!state.audit.length) {
    target.innerHTML = `<div class="empty-state"><p>Activity will appear after you add or check a server, or an agent uses a tool.</p></div>`;
    return;
  }
  target.innerHTML = state.audit.slice(0, 25).map(event => `
    <div class="audit-item">
      <span class="audit-action">${escapeHTML(event.action)}</span>
      <span class="audit-status ${escapeHTML(event.status)}">${escapeHTML(event.status)}</span>
      <span class="audit-summary">${escapeHTML(event.summary)}</span>
      <time class="audit-time">${relativeTime(event.createdAt)}</time>
    </div>`).join("");
}

function renderOperations() {
  $("#monitor-list").innerHTML = state.monitors.length ? state.monitors.map(item => `
    <div class="compact-item"><div><strong>${escapeHTML(item.name)}</strong><span class="subtle">${escapeHTML(item.scheduleValue)} · ${escapeHTML(item.timezone)}</span></div><code>${escapeHTML(item.lastState)}</code></div>
  `).join("") : `<p class="subtle">No monitors configured.</p>`;
  $("#job-list").innerHTML = state.jobs.length ? state.jobs.map(item => `
    <div class="compact-item"><div><strong>${escapeHTML(item.name)}</strong><span class="subtle">${escapeHTML(item.jobType)} · server ${item.targetId}</span></div><code>v${item.currentVersion}</code></div>
  `).join("") : `<p class="subtle">No jobs submitted.</p>`;
  $("#approval-list").innerHTML = state.approvals.length ? state.approvals.map(item => `
    <div class="compact-item"><div><strong>${escapeHTML(item.operation)}</strong><span class="subtle">${escapeHTML(item.reason || item.risk)}</span></div><code>${escapeHTML(item.status)}</code></div>
  `).join("") : `<p class="subtle">No pending approvals.</p>`;
}

function statusFromCheck(check = {}) {
  if (check.status) return check.status;
  return {
    hostname: check.hostname || "",
    os: check.os || "",
    kernel: check.kernel || "",
    uptime: check.uptime || "",
    latencyMs: check.latencyMs || 0,
    legacyDisk: check.disk || "",
    filesystems: [], blockDevices: [], networkInterfaces: []
  };
}

function openServerDetails(server, check = null) {
  state.details = {
    server: { ...server },
    tab: "overview",
    status: check ? statusFromCheck(check) : null,
    services: null,
    failedServices: null,
    logs: null,
    history: null,
	intelligence: null,
	serviceInventory: null,
	packages: null,
	reasoning: null,
	logIntelligence: null,
	relationships: null,
	discoverySchedule: null,
    metricsRange: "24h",
    historyTable: false,
    historyRequest: null
  };
  if (check) {
    state.details.server.lastCheckedAt = new Date().toISOString();
    state.details.server.lastError = check.error || "";
    state.details.server.lastStatus = check.ok === false ? "offline" : "online";
  }
  $("#details-title").textContent = server.name;
  $("#details-subtitle").textContent = `${server.username}@${server.host}:${server.port}`;
  detailsDialog.querySelectorAll("[data-details-tab]").forEach(button =>
    button.classList.toggle("active", button.dataset.detailsTab === "overview")
  );
  detailsDialog.showModal();
	const discoverButton = detailsDialog.querySelector("[data-discover-now]");
	if (discoverButton) discoverButton.hidden = !can("operations.write");
  loadDetailsTab("overview", !state.details.status);
}

function overviewMarkup(server, status) {
  if (!status) return `<div class="details-state">No live status has been collected.</div>`;
  const disk = status.rootDisk
    ? `${formatBytes(status.rootDisk.usedBytes)} / ${formatBytes(status.rootDisk.totalBytes)} (${Number(status.rootDisk.usedPercent || 0).toFixed(1)}%)`
    : (status.legacyDisk || "Unavailable");
  const failedCount = state.details.failedServices?.length || 0;
  const health = healthSummary(status, failedCount);
  return `<div class="server-summary-header">
    <div><strong>${escapeHTML(server.name)}</strong><span>${escapeHTML(status.os || "Unknown OS")}</span><span>${Number(status.cpu?.cores || 0)} CPU cores · ${formatBytes(status.memory?.totalBytes)} RAM · ${formatBytes(status.rootDisk?.totalBytes)} disk</span></div>
    <div><small>HEALTH</small><strong>${escapeHTML(health.label)}</strong><small>LAST CHECK</small><span>${escapeHTML(relativeTime(server.lastCheckedAt || status.collectedAt))}</span></div>
  </div>
  ${failedCount ? `<button class="failed-services-warning" data-show-failed-services>${failedCount} failed service${failedCount === 1 ? "" : "s"} detected</button>` : ""}
  <section class="health-score-card"><div><small>SERVER HEALTH SCORE</small><strong>${health.score}<span>/100</span></strong></div><div class="health-checks">${health.checks.map(item => `<span><b>${item.name}</b><i class="health-${item.state.toLowerCase()}">${item.state}</i></span>`).join("")}</div></section>
  <div class="overview-grid">
    <article><small>STATUS</small><strong class="status-${escapeHTML(server.lastStatus || "unknown")}">${escapeHTML(server.lastStatus || "unknown")}</strong></article>
    <article><small>HOSTNAME</small><strong>${escapeHTML(status.hostname || "Unavailable")}</strong></article>
    <article><small>OPERATING SYSTEM</small><strong>${escapeHTML(status.os || "Unavailable")}</strong></article>
    <article><small>KERNEL</small><strong>${escapeHTML(status.kernel || "Unavailable")}</strong></article>
    <article><small>UPTIME</small><strong>${escapeHTML(status.uptime || "Unavailable")}</strong></article>
    <article><small>LATENCY</small><strong>${Number(status.latencyMs || 0)} ms</strong></article>
    <article><small>ROOT DISK</small><strong>${escapeHTML(disk)}</strong></article>
    <article><small>LAST CHECKED</small><strong>${escapeHTML(formatDate(server.lastCheckedAt || status.collectedAt))}</strong></article>
    <article class="wide"><small>LAST ERROR</small><strong class="${server.lastError ? "danger-text" : ""}">${escapeHTML(server.lastError || "None")}</strong></article>
  </div>`;
}

function healthSummary(status, failedCount) {
  const checks = [
    { name: "CPU", value: Number(status.cpu?.usedPercent || 0) },
    { name: "Memory", value: Number(status.memory?.usedPercent || 0) },
    { name: "Disk", value: Number(status.rootDisk?.usedPercent || 0) }
  ].map(item => ({ ...item, state: item.value >= 90 ? "CRITICAL" : item.value >= 75 ? "WARNING" : "OK" }));
  checks.push({ name: "Services", state: failedCount ? "WARNING" : "OK" });
  let score = 100;
  for (const item of checks) score -= item.state === "CRITICAL" ? 25 : item.state === "WARNING" ? 10 : 0;
  score = Math.max(0, score);
  return { score, checks, label: score >= 90 ? "Good" : score >= 70 ? "Warning" : "Critical" };
}

function hardwareMarkup(status) {
  if (!status) return `<div class="details-state">Hardware status has not been loaded.</div>`;
  const memory = status.memory || {};
  const swap = status.swap || {};
  const load = status.load || {};
  const loads = [
    ["1 minute", Number(load.oneMinute || 0)],
    ["5 minutes", Number(load.fiveMinutes || 0)],
    ["15 minutes", Number(load.fifteenMinutes || 0)]
  ];
  const loadScale = Math.max(Number(status.cpu?.threads || 1), ...loads.map(item => item[1]), 1);
  return `<div class="details-section">
    <div class="overview-grid hardware-grid">
      <article class="wide"><small>CPU MODEL</small><strong>${escapeHTML(status.cpu?.model || "Unavailable")}</strong></article>
      <article><small>VENDOR</small><strong>${escapeHTML(status.cpu?.vendor || "Unavailable")}</strong></article>
      <article><small>ARCHITECTURE</small><strong>${escapeHTML(status.cpu?.architecture || "Unavailable")}</strong></article>
      <article><small>PHYSICAL CORES</small><strong>${Number(status.cpu?.cores || 0)}</strong></article>
      <article><small>THREADS</small><strong>${Number(status.cpu?.threads || 0)}</strong></article>
      <article><small>CPU USAGE</small><strong>${Number(status.cpu?.usedPercent || 0).toFixed(1)}%</strong>${usageBar(status.cpu?.usedPercent)}</article>
      <article><small>CPU TEMPERATURE</small><strong>${status.cpu?.temperatureC == null ? "Unavailable" : `${Number(status.cpu.temperatureC).toFixed(1)} °C`}</strong></article>
      <article><small>PROCESSES</small><strong>${Number(status.processCount || 0)}</strong></article>
      <article><small>RAM USED</small><strong>${formatBytes(memory.usedBytes)} / ${formatBytes(memory.totalBytes)}</strong><span>${Number(memory.usedPercent || 0).toFixed(1)}% · ${formatBytes(memory.availableBytes)} available · ${formatBytes(memory.cachedBytes)} cached</span>${usageBar(memory.usedPercent)}</article>
      <article><small>SWAP USED</small><strong>${formatBytes(swap.usedBytes)} / ${formatBytes(swap.totalBytes)}</strong><span>${Number(swap.usedPercent || 0).toFixed(1)}%</span></article>
    </div>
    <section class="load-chart" aria-label="System load averages">
      <h3>System load</h3>
      ${loads.map(([label, value]) => `<div class="load-row"><span>${label}</span><div class="load-track"><i style="width:${Math.min(100, value / loadScale * 100).toFixed(1)}%"></i></div><strong>${value.toFixed(2)}</strong></div>`).join("")}
      <small>Scale: ${loadScale.toFixed(2)} (${Number(status.cpu?.threads || 0)} logical threads)</small>
    </section>
    ${processTable("Top CPU processes", status.topCPUProcesses || [])}
    ${processTable("Top memory processes", status.topMemoryProcesses || [])}
  </div>`;
}

function processTable(title, processes) {
  return `<section class="process-section"><h3>${escapeHTML(title)}</h3>${processes.length ? `<div class="details-table-scroll"><table class="details-table"><thead><tr><th>PID</th><th>User</th><th>Process</th><th>CPU</th><th>Memory</th><th>RSS</th></tr></thead><tbody>${processes.map(item => `<tr><td>${Number(item.pid)}</td><td>${escapeHTML(item.user)}</td><td><code>${escapeHTML(item.name)}</code></td><td>${Number(item.cpuPercent || 0).toFixed(1)}%</td><td>${Number(item.memoryPercent || 0).toFixed(1)}%</td><td>${formatBytes(item.rssBytes)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="details-state compact">No safe process summary is available.</div>`}</section>`;
}

function usageBar(value) {
  const percent = Math.max(0, Math.min(100, Number(value || 0)));
  const level = percent >= 90 ? "critical" : percent >= 75 ? "warning" : "normal";
  return `<div class="usage-track" role="meter" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${percent.toFixed(1)}"><i class="${level}" style="width:${percent.toFixed(1)}%"></i></div>`;
}

function storageMarkup(status) {
  const filesystems = status?.filesystems || [];
  const devices = status?.blockDevices || [];
  return `<div class="details-section">
    <h3>Filesystems</h3>
    ${filesystems.length ? `<div class="details-table-scroll"><table class="details-table"><thead><tr><th>Mount</th><th>Filesystem</th><th>Type</th><th>Used</th><th>Available</th><th>Usage</th></tr></thead><tbody>
      ${filesystems.map(item => `<tr><td><code>${escapeHTML(item.mountpoint)}</code></td><td>${escapeHTML(item.filesystem)}</td><td>${escapeHTML(item.type || "—")}</td><td>${formatBytes(item.usedBytes)} / ${formatBytes(item.totalBytes)}</td><td>${formatBytes(item.availableBytes)}</td><td><span>${Number(item.usedPercent || 0).toFixed(1)}%</span>${usageBar(item.usedPercent)}</td></tr>`).join("")}
    </tbody></table></div>` : `<div class="details-state compact">No filesystem data returned.</div>`}
    <h3>Block devices</h3>
    ${devices.length ? `<div class="details-table-scroll"><table class="details-table"><thead><tr><th>Device</th><th>Parent</th><th>Type</th><th>Size</th><th>Filesystem</th><th>Mountpoints</th></tr></thead><tbody>
      ${devices.map(item => `<tr><td><code>${escapeHTML(item.name)}</code></td><td>${escapeHTML(item.parent || "—")}</td><td>${escapeHTML(item.type)}</td><td>${formatBytes(item.sizeBytes)}</td><td>${escapeHTML(item.filesystem || "—")}</td><td>${escapeHTML((item.mountpoints || []).join(", ") || "—")}</td></tr>`).join("")}
    </tbody></table></div>` : `<div class="details-state compact">No block-device data returned.</div>`}
  </div>`;
}

function networkMarkup(status) {
  const interfaces = status?.networkInterfaces || [];
  if (!interfaces.length) return `<div class="details-state">No network interfaces returned.</div>`;
  return `<div class="details-table-scroll"><table class="details-table"><thead><tr><th>Interface</th><th>State</th><th>MAC</th><th>Addresses</th><th>Received</th><th>Transmitted</th></tr></thead><tbody>
    ${interfaces.map(item => `<tr><td><code>${escapeHTML(item.name)}</code></td><td>${escapeHTML(item.state || "unknown")}</td><td><code>${escapeHTML(item.mac || "—")}</code></td><td>${(item.addresses || []).map(address => `<code>${escapeHTML(address.address)}/${Number(address.prefixLength)}</code>`).join("<br>") || "—"}</td><td>${formatBytes(item.rxBytes)}</td><td>${formatBytes(item.txBytes)}</td></tr>`).join("")}
  </tbody></table></div>`;
}

function servicesMarkup(services, failedServices) {
  return `<div class="details-toolbar">
      <input id="service-filter" placeholder="Filter service name" maxlength="128">
      <select id="service-state"><option value="all">All services</option><option value="active">Running only</option><option value="failed">Failed only</option><option value="enabled">Enabled only</option></select>
      <select id="service-category"><option value="all">All categories</option><option value="web">Web</option><option value="database">Database</option><option value="docker">Docker</option><option value="system">System</option><option value="other">Other</option></select>
      <button class="button button-quiet" id="service-apply">Apply</button>
    </div>
    <section class="failed-summary"><strong>Failed services: ${failedServices?.length || 0}</strong>${failedServices?.length ? `<button class="button button-quiet" data-services-failed-only>Show failed only</button><ul>${failedServices.map(item => `<li><code>${escapeHTML(item.name)}</code></li>`).join("")}</ul>` : `<span>No failed services detected.</span>`}</section>
    ${services?.length ? `<div class="details-table-scroll"><table class="details-table"><thead><tr><th>Service</th><th>Category</th><th>Description</th><th>Load</th><th>Active</th><th>Enabled</th><th>Substate</th></tr></thead><tbody>
      ${services.map(item => `<tr><td><code>${escapeHTML(item.name)}</code></td><td><span class="status-badge service-category-${escapeHTML(item.category)}">${escapeHTML(item.category || "other")}</span></td><td>${escapeHTML(item.description || "—")}</td><td>${escapeHTML(item.loadState)}</td><td><span class="status-badge service-state-${escapeHTML(item.activeState)}">${escapeHTML(item.activeState)}</span></td><td><span class="status-badge service-enabled-${escapeHTML(item.enabledState)}">${escapeHTML(item.enabledState || "unknown")}</span></td><td>${escapeHTML(item.subState)}</td></tr>`).join("")}
    </tbody></table></div>` : `<div class="details-state compact">No services match this filter.</div>`}`;
}

function logsMarkup(entries) {
  return `<div class="details-toolbar">
      <input id="log-service" placeholder="Service, for example nginx" maxlength="128">
      <select id="log-scope"><option value="system" selected>System/service logs only</option><option value="application">Application logs (sanitized)</option></select>
      <select id="log-severity"><option value="info" selected>INFO and above</option><option value="warn">WARN and above</option><option value="error">ERROR and above</option><option value="critical">CRITICAL only</option></select>
      <label class="debug-toggle"><input type="checkbox" id="log-debug"> Show debug logs</label>
      <select id="log-lines"><option>50</option><option selected>100</option><option>200</option></select>
      <select id="log-range"><option value="15">Last 15 minutes</option><option value="60" selected>Last hour</option><option value="360">Last 6 hours</option><option value="1440">Last 24 hours</option></select>
      <button class="button button-quiet" id="logs-apply">Load logs</button>
    </div>
    <p class="details-notice">Safe mode excludes HTTP access-event dumps by default. Authentication logs are blocked, and request headers, identities, addresses, credentials, tokens, cookies, and secrets are removed or redacted server-side.</p>
    ${entries?.length ? `<div class="journal-list">${entries.map(item => `<article><time>${escapeHTML(formatDate(item.timestamp))}</time><code>${escapeHTML(item.service || "system")}</code><span class="journal-priority">${escapeHTML(item.priority || "")}</span><p>${escapeHTML(item.message)}</p></article>`).join("")}</div>` : `<div class="details-state compact">No safe journal entries matched this request.</div>`}`;
}

function getSeriesDataState(points, key) {
  const samples = (Array.isArray(points) ? points : []).flatMap(point => {
    const value = point?.[key];
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return [];
    return [{ value: Number(value), timestamp: point.timestamp }];
  });
  if (samples.length === 0) return { state: "empty", samples };
  if (samples.length === 1) return { state: "sparse", samples };
  return { state: "ready", samples };
}

function metricChart(title, points, series, unit = "", color = "#82e3b5") {
  const width = 640, height = 180, pad = 28;
  const dataState = getSeriesDataState(points, series);
  if (dataState.state === "empty") return `<article class="metric-chart"><h3>${escapeHTML(title)}</h3><div class="details-state compact">No monitoring data is available for this time range.</div></article>`;
  if (dataState.state === "sparse") {
    const sample = dataState.samples[0];
    return `<article class="metric-chart"><h3>${escapeHTML(title)}</h3><div class="details-state compact"><strong>Only one sample is available. At least two samples are required to display a trend.</strong><small>${escapeHTML(formatDate(sample.timestamp))} · ${sample.value.toFixed(2)} ${escapeHTML(unit)}</small></div></article>`;
  }
  const values = dataState.samples.map(sample => sample.value);
  const minimum = Math.min(0, ...values), maximum = Math.max(...values), span = Math.max(maximum - minimum, 1);
  const path = key => points.map((point, index) => {
    const value = point[key];
    if (value === null || value === undefined || !Number.isFinite(Number(value))) return null;
    const x = pad + (points.length === 1 ? 0 : index * (width - pad * 2) / (points.length - 1));
    const y = height - pad - ((Number(value) - minimum) / span) * (height - pad * 2);
    return { x, y, value: Number(value), timestamp: point.timestamp };
  });
  const svgSeries = (key, stroke) => {
    let open = false;
    const coordinates = path(key);
    const d = coordinates.map(item => { if (!item) { open = false; return ""; } const command = open ? "L" : "M"; open = true; return `${command}${item.x.toFixed(1)},${item.y.toFixed(1)}`; }).join(" ");
    const dots = coordinates.filter(Boolean).map(item => `<circle cx="${item.x.toFixed(1)}" cy="${item.y.toFixed(1)}" r="2.5"><title>${escapeHTML(formatDate(item.timestamp))}: ${item.value.toFixed(2)} ${escapeHTML(unit)}</title></circle>`).join("");
    return `<g style="color:${stroke}"><path d="${d}" fill="none" stroke="currentColor" stroke-width="2" vector-effect="non-scaling-stroke"/>${dots}</g>`;
  };
  return `<article class="metric-chart"><h3>${escapeHTML(title)}</h3><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeHTML(title)} historical chart">${svgSeries(series, color)}</svg><small>${minimum.toFixed(1)}–${maximum.toFixed(1)} ${escapeHTML(unit)}</small></article>`;
}

function historyMarkup(history) {
  const points = history?.points || [];
  const range = state.details.metricsRange || "24h";
  const controls = `<div class="history-controls"><label>Time range <select id="metrics-range"><option value="1h">Last hour</option><option value="6h">Last 6 hours</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option></select></label><label class="debug-toggle"><input type="checkbox" id="history-table-toggle" ${state.details.historyTable ? "checked" : ""}> Table view</label></div>`;
  if (!points.length) return `${controls}<div class="details-state">No monitoring history is available for this time range.</div>`;
  const chartPoints = points.map(point => ({ ...point, memoryPercent: point.memoryTotalBytes ? point.memoryUsedBytes * 100 / point.memoryTotalBytes : null }));
  const charts = `<div class="metrics-grid">
    ${metricChart("CPU usage", chartPoints, "cpuPercent", "%")}
    ${metricChart("Memory usage", chartPoints, "memoryPercent", "%")}
    ${metricChart("Disk usage", chartPoints, "diskUsagePercent", "%")}
    ${metricChart("Load average", chartPoints, "load1", "load", "#82e3b5")}
    ${metricChart("SSH latency", chartPoints, "latencyMs", "ms", "#7fb6ef")}
    ${metricChart("Network RX throughput", chartPoints, "networkRxBytesPerSecond", "B/s", "#82e3b5")}
    ${metricChart("Network TX throughput", chartPoints, "networkTxBytesPerSecond", "B/s", "#e8b15b")}
    ${metricChart("Failed services", chartPoints, "failedServices", "services", "#ef7f78")}
  </div>`;
  const table = `<div class="history-table-fallback" ${state.details.historyTable ? "" : "hidden"}><div class="details-table-scroll"><table class="details-table"><thead><tr><th>Collected</th><th>CPU</th><th>Memory</th><th>Load (1m)</th><th>Disk</th><th>Failed services</th><th>Latency</th></tr></thead><tbody>
    ${points.map(item => `<tr><td>${escapeHTML(formatDate(item.timestamp))}</td><td>${Number(item.cpuPercent || 0).toFixed(1)}%</td><td>${formatBytes(item.memoryUsedBytes || 0)} / ${formatBytes(item.memoryTotalBytes || 0)}</td><td>${Number(item.load1 || 0).toFixed(2)}</td><td>${Number(item.diskUsagePercent || 0).toFixed(1)}%</td><td>${Number(item.failedServices || 0)}</td><td>${Number(item.latencyMs || 0)} ms</td></tr>`).join("")}
  </tbody></table></div></div>`;
  setTimeout(() => { const selector = $("#metrics-range"); if (selector) selector.value = range; }, 0);
  return controls + charts + table;
}

function discoveryMarkup(intelligence) {
  const facts = intelligence?.facts || [];
  const run = intelligence?.latestRun;
  const fact = (category, name) => facts.find(item => item.category === category && item.name === name);
  const value = (category, name) => fact(category, name)?.value || "Unavailable";
  const outcome = state => `<span class="status-badge status-${escapeHTML(state || "unknown")}">${escapeHTML(state || "not collected")}</span>`;
  return `<div class="details-section">
    <section class="summary-card"><h3>Latest discovery</h3>${run ? `<p><strong>${escapeHTML(run.overallOutcome)}</strong> · ${escapeHTML(formatDate(run.finishedAt || run.startedAt))}</p><div class="health-checks"><span>System ${outcome(run.systemOutcome)}</span><span>Hardware ${outcome(run.hardwareOutcome)}</span><span>Services ${outcome(run.servicesOutcome)}</span><span>Packages ${outcome(run.packagesOutcome)}</span></div>` : `<div class="details-state compact">Discovery has not run for this server.</div>`}</section>
    <div class="overview-grid"><article><h3>System</h3><dl><dt>OS</dt><dd>${escapeHTML(value("system","os_name"))}</dd><dt>Version</dt><dd>${escapeHTML(value("system","os_version_id"))}</dd><dt>Kernel</dt><dd>${escapeHTML(value("system","kernel_release"))}</dd><dt>Architecture</dt><dd>${escapeHTML(value("system","machine_architecture"))}</dd><dt>Hostname</dt><dd>${escapeHTML(value("system","hostname"))}</dd></dl></article><article><h3>Hardware</h3><dl><dt>Logical CPUs</dt><dd>${escapeHTML(value("hardware","online_logical_cpu_count"))}</dd><dt>Memory</dt><dd>${escapeHTML(value("hardware","mem_total_bytes"))} bytes</dd></dl></article></div>
    <p class="details-notice">Infrastructure facts describe what exists. Metrics and monitoring history remain separate operational evidence.</p>
  </div>`;
}

function inventoryMarkup(data, kind) {
  const items = data?.items || [];
  const query = kind === "packages" ? `<label>Search <input id="inventory-search" type="search" placeholder="Filter package, architecture, or version"></label>` : `<label>Search <input id="inventory-search" type="search" placeholder="Filter service or unit-file state"></label>`;
  const rows = items.map(item => {
    const attrs = item.attributes || {};
    return kind === "packages" ? `<tr data-inventory-text="${escapeHTML(`${attrs.package_name || item.identity} ${attrs.architecture || ""} ${attrs.version || ""}`.toLowerCase())}"><td><code>${escapeHTML(attrs.package_name || item.identity)}</code></td><td>${escapeHTML(attrs.architecture || "")}</td><td>${escapeHTML(attrs.version || "")}</td><td>${escapeHTML(formatDate(item.collectedAt))}</td></tr>` : `<tr data-inventory-text="${escapeHTML(`${item.identity} ${attrs.unit_file_state || ""} ${attrs.preset || ""}`.toLowerCase())}"><td><code>${escapeHTML(item.identity)}</code></td><td>${escapeHTML(attrs.unit_file_state || "")}</td><td>${escapeHTML(attrs.preset || "")}</td><td>${escapeHTML(formatDate(item.collectedAt))}</td></tr>`;
  }).join("");
  return `<div class="details-toolbar">${query}<span>${items.length}${data?.more ? "+" : ""} current records</span></div>${items.length ? `<div class="details-table-scroll"><table class="details-table"><thead><tr>${kind === "packages" ? "<th>Package</th><th>Architecture</th><th>Version</th>" : "<th>Service</th><th>Unit-file state</th><th>Preset</th>"}<th>Collected</th></tr></thead><tbody>${rows}</tbody></table></div>${data?.more ? `<button class="button button-quiet" data-inventory-more="${kind}">Load more</button>` : ""}` : `<div class="details-state">No authoritative ${escapeHTML(kind)} inventory is available. Run discovery first.</div>`}`;
}

function findingsMarkup(intelligence) {
  const items = intelligence?.findings || [];
  return items.length ? `<div class="journal-list">${items.map(item => `<article><time>${escapeHTML(formatDate(item.observedAt))}</time><span class="status-badge">${escapeHTML(item.severity)}</span><h3>${escapeHTML(item.summary)}</h3><p>${escapeHTML(item.explanation)}</p><strong>Recommendation</strong><p>${escapeHTML(item.recommendation)}</p></article>`).join("")}</div>` : `<div class="details-state"><strong>No active infrastructure findings.</strong><p>InfraForge found no deterministic Phase 3 discovery issue requiring operator attention.</p></div>`;
}

function reasoningMarkup(history) {
  const runs = history?.runs || [];
  const cards = runs.map(item => { const run=item.run||{}; const analysis=item.analysis; return `<article class="reasoning-card"><header><span class="status-badge status-${escapeHTML(run.status||"unknown")}">${escapeHTML(run.status||"unknown")}</span><time>${escapeHTML(formatDate(run.startedAt))}</time></header><h3>${escapeHTML(run.objective||"Analysis")}</h3>${analysis ? `<p><strong>${escapeHTML(analysis.problemStatement)}</strong></p><p>${escapeHTML(analysis.explanation)}</p><small>Confidence ${Math.round(Number(analysis.confidence||0)*100)}% · advisory inference, not authoritative fact</small><h4>Recommendations</h4><ul>${(analysis.recommendations||[]).map(value=>`<li>${escapeHTML(value.summary)} <span class="status-badge">${escapeHTML(value.risk)}</span></li>`).join("")||"<li>No recommendation returned.</li>"}</ul>` : `<p class="subtle">${escapeHTML(run.errorSummary||"No structured result is available.")}</p>`}</article>`; }).join("");
  return `<div class="details-section"><form id="reasoning-form" class="reasoning-form"><label>Analysis objective<textarea name="objective" maxlength="2000" required placeholder="Explain the most likely cause of the current server issue and recommend safe next steps."></textarea></label><button class="button button-primary" ${can("reasoning.run")?"":"disabled"}>Analyze bounded evidence</button></form><p class="details-notice">Reasoning receives only bounded, server-scoped, normalized evidence. Results are advisory and cannot execute infrastructure actions.</p>${cards||`<div class="details-state">No reasoning runs exist for this server.</div>`}</div>`;
}

function logIntelligenceMarkup(data) { const items=data?.evidence||[]; return `<div class="details-section"><div class="details-toolbar"><button class="button button-primary" data-refresh-log-intelligence ${can("knowledge.logs.read")&&can("operations.read")?"":"disabled"}>Refresh bounded evidence</button><span>Sanitized before persistence · ${items.length}${data?.more?"+":""} records</span></div><p class="details-notice">Normalized operational evidence only. Authentication material, request identity metadata, credentials, and unlimited raw journal output are never persisted.</p>${items.length?`<div class="journal-list">${items.map(item=>`<article><time>${escapeHTML(formatDate(item.lastObserved))}</time><span class="status-badge">${escapeHTML(item.severity)}</span><code>${escapeHTML(item.service||item.source)}</code><p>${escapeHTML(item.message)}</p><small>${Number(item.occurrenceCount)} occurrence(s) · ${escapeHTML(item.state)} · ${escapeHTML(item.provenance)}</small></article>`).join("")}</div>`:`<div class="details-state">No persistent operational evidence is available. Refreshing is explicit and bounded.</div>`}</div>`; }
function relationshipsMarkup(data) { const items=data?.relationships||[]; return `<div class="details-section"><p class="details-notice">Observed edges come from authoritative discovery. Inferred edges remain separately labeled and confidence-scored.</p>${items.length?`<div class="details-table-scroll"><table class="details-table"><thead><tr><th>Class</th><th>Source</th><th>Relationship</th><th>Target</th><th>State</th><th>Provenance</th></tr></thead><tbody>${items.map(item=>`<tr><td><span class="status-badge">${escapeHTML(item.class)}</span></td><td><code>${escapeHTML(item.sourceKind+":"+item.sourceIdentifier)}</code></td><td>${escapeHTML(item.type)}</td><td><code>${escapeHTML(item.targetKind+":"+item.targetIdentifier)}</code></td><td>${escapeHTML(item.state)}</td><td>${escapeHTML(item.provenance)}${item.confidence==null?"":` · ${Math.round(Number(item.confidence)*100)}%`}</td></tr>`).join("")}</tbody></table></div>`:`<div class="details-state">No current relationships are available. Run successful discovery first.</div>`}</div>`; }
function discoveryScheduleMarkup(data){const item=data?.schedule;const enabled=Boolean(item?.enabled);return `<div class="details-section"><form id="discovery-schedule-form" class="reasoning-form"><label><input type="checkbox" name="enabled" ${enabled?"checked":""}> Enable recurring read-only discovery</label><label>Interval (seconds)<input type="number" name="intervalSeconds" min="300" max="2592000" value="${Number(item?.intervalSeconds||data?.defaults?.intervalSeconds||3600)}"></label><input type="hidden" name="revision" value="${Number(item?.revision||0)}"><button class="button button-primary" ${can("discovery.schedule")?"":"disabled"}>Save schedule</button></form><div class="overview-grid"><article><small>STATE</small><strong>${escapeHTML(item?.state||"disabled")}</strong></article><article><small>NEXT RUN</small><strong>${escapeHTML(formatDate(item?.nextRunAt))}</strong></article><article><small>LAST SUCCESS</small><strong>${escapeHTML(formatDate(item?.lastSuccessfulAt))}</strong></article><article><small>LAST FAILURE</small><strong>${escapeHTML(item?.failureCode||"None")}</strong></article></div><p class="details-notice">Schedules are opt-in, coalesce missed runs, skip overlap, and use the same pinned-host-key read-only discovery path as Discover Now. They never call AI automatically.</p></div>`}

function renderDetails() {
  const { server, tab, status, services, failedServices, logs, history, intelligence, serviceInventory, packages } = state.details;
  if (!server) return;
  if (tab === "overview") detailsContent.innerHTML = overviewMarkup(server, status);
  if (tab === "hardware") detailsContent.innerHTML = hardwareMarkup(status);
  if (tab === "storage") detailsContent.innerHTML = storageMarkup(status);
  if (tab === "network") detailsContent.innerHTML = networkMarkup(status);
  if (tab === "services") detailsContent.innerHTML = servicesMarkup(services || [], failedServices || []);
  if (tab === "logs") detailsContent.innerHTML = logsMarkup(logs || []);
  if (tab === "history") detailsContent.innerHTML = historyMarkup(history || []);
	if (tab === "discovery") detailsContent.innerHTML = discoveryMarkup(intelligence);
	if (tab === "service-inventory") detailsContent.innerHTML = inventoryMarkup(serviceInventory, "services");
	if (tab === "packages") detailsContent.innerHTML = inventoryMarkup(packages, "packages");
	if (tab === "findings") detailsContent.innerHTML = findingsMarkup(intelligence);
	if (tab === "reasoning") detailsContent.innerHTML = reasoningMarkup(state.details.reasoning);
	if (tab === "log-intelligence") detailsContent.innerHTML = logIntelligenceMarkup(state.details.logIntelligence);
	if (tab === "relationships") detailsContent.innerHTML = relationshipsMarkup(state.details.relationships);
	if (tab === "discovery-schedule") detailsContent.innerHTML = discoveryScheduleMarkup(state.details.discoverySchedule);
}

async function loadDetailsTab(tab, force = false) {
  const details = state.details;
  if (!details.server) return;
	if (tab !== "history" && details.historyRequest) { details.historyRequest.abort(); details.historyRequest = null; }
  const serviceName = $("#service-filter")?.value.trim() || "";
  const selectedServiceState = $("#service-state")?.value || "all";
  const selectedServiceCategory = $("#service-category")?.value || "all";
  const logService = $("#log-service")?.value.trim() || "";
  const selectedLogScope = $("#log-scope")?.value || "system";
  const selectedLogSeverity = $("#log-severity")?.value || "info";
  const includeDebug = $("#log-debug")?.checked || false;
  const selectedLogLines = $("#log-lines")?.value || "100";
  const selectedLogRange = $("#log-range")?.value || "60";
  details.tab = tab;
  detailsDialog.querySelectorAll("[data-details-tab]").forEach(button =>
    button.classList.toggle("active", button.dataset.detailsTab === tab)
  );
  detailsContent.innerHTML = `<div class="details-state loading-state"><span class="loading-spinner"></span>Loading ${escapeHTML(tab)}…</div>`;
  try {
    if (["overview", "hardware", "storage", "network"].includes(tab)) {
      if (force || !details.status) {
        const result = await api(`/api/servers/${details.server.id}/status`);
        details.status = result.status;
        details.server = result.server || details.server;
      }
      if (tab === "overview" && (force || !details.failedServices)) {
        const result = await api(`/api/servers/${details.server.id}/services?state=failed`);
        details.failedServices = result.failedServices || result.services || [];
      }
    } else if (tab === "services") {
      if (force || !details.services) {
        const result = await api(`/api/servers/${details.server.id}/services?name=${encodeURIComponent(serviceName)}&state=${encodeURIComponent(selectedServiceState)}&category=${encodeURIComponent(selectedServiceCategory)}`);
        details.services = result.services || [];
        details.failedServices = result.failedServices || [];
      }
    } else if (tab === "logs") {
      if (force || !details.logs) {
        const result = await api(`/api/servers/${details.server.id}/logs?service=${encodeURIComponent(logService)}&scope=${encodeURIComponent(selectedLogScope)}&severity=${encodeURIComponent(selectedLogSeverity)}&includeDebug=${includeDebug}&lines=${selectedLogLines}&sinceMinutes=${selectedLogRange}`);
        details.logs = result.entries || [];
      }
    } else if (tab === "history") {
      if (force || !details.history) {
		if (details.historyRequest) details.historyRequest.abort();
		const controller = new AbortController();
		details.historyRequest = controller;
		const serverID = details.server.id;
		const requestedRange = details.metricsRange || "24h";
		const result = await api(`/api/servers/${serverID}/metrics?range=${encodeURIComponent(requestedRange)}`, { signal: controller.signal });
		if (details.historyRequest !== controller || details.server?.id !== serverID || details.tab !== "history") return;
		details.historyRequest = null;
		details.history = result;
      }
	} else if (tab === "discovery" || tab === "findings") {
	  if (force || !details.intelligence) {
		const result = await api(`/api/servers/${details.server.id}/intelligence`);
		details.intelligence = result.intelligence;
	  }
	} else if (tab === "service-inventory" || tab === "packages") {
	  const key = tab === "packages" ? "packages" : "serviceInventory";
	  const scope = tab === "packages" ? "packages" : "services";
	  if (force || !details[key]) details[key] = await api(`/api/servers/${details.server.id}/inventory/${scope}?limit=200`);
	} else if (tab === "reasoning") {
	  if (force || !details.reasoning) details.reasoning = await api(`/api/servers/${details.server.id}/reasoning?limit=20`);
	} else if (tab === "log-intelligence") {
	  if (force || !details.logIntelligence) details.logIntelligence = await api(`/api/servers/${details.server.id}/log-intelligence?limit=100`);
	} else if (tab === "relationships") {
	  if (force || !details.relationships) details.relationships = await api(`/api/servers/${details.server.id}/relationships?limit=200`);
	} else if (tab === "discovery-schedule") {
	  if (force || !details.discoverySchedule) details.discoverySchedule = await api(`/api/servers/${details.server.id}/discovery-schedule`);
    }
    renderDetails();
    if (tab === "services") {
      if ($("#service-filter")) $("#service-filter").value = serviceName;
      if ($("#service-state")) $("#service-state").value = selectedServiceState;
      if ($("#service-category")) $("#service-category").value = selectedServiceCategory;
    }
    if (tab === "logs") {
      if ($("#log-service")) $("#log-service").value = logService;
      if ($("#log-scope")) $("#log-scope").value = selectedLogScope;
      if ($("#log-severity")) $("#log-severity").value = selectedLogSeverity;
      if ($("#log-debug")) $("#log-debug").checked = includeDebug;
      if ($("#log-lines")) $("#log-lines").value = selectedLogLines;
      if ($("#log-range")) $("#log-range").value = selectedLogRange;
    }
  } catch (error) {
	if (error.name === "AbortError") return;
    detailsContent.innerHTML = detailError(error);
  }
}

async function load(showErrors = true) {
  try {
    const [status, servers, audit, monitors, jobs, approvals] = await Promise.all([
      api("/api/status"), api("/api/servers"),
      can("audit.read") ? api("/api/audit?limit=50") : Promise.resolve({ events: [] }),
      can("jobs.read") ? api("/api/monitors?limit=12") : Promise.resolve({ monitors: [] }),
      can("jobs.read") ? api("/api/jobs?limit=12") : Promise.resolve({ jobs: [] }),
      (can("operations.write") || can("operations.approve")) ? api("/api/approvals?status=pending&limit=12") : Promise.resolve({ approvals: [] })
    ]);
    state.status = status;
    state.servers = servers.servers || [];
    state.audit = audit.events || [];
    state.monitors = monitors.monitors || [];
    state.jobs = jobs.jobs || [];
    state.approvals = approvals.approvals || [];
    renderStatus();
    renderServers();
    renderAudit();
    renderOperations();
  } catch (error) {
    if (error.status === 401) {
      showLogin();
      return;
    }
    if (showErrors) notify(error.message, true);
  }
}

function updateCredentialFields() {
  const key = form.elements.authType.value === "private_key";
  form.querySelectorAll(".password-field").forEach(node => node.hidden = key);
  form.querySelectorAll(".key-field").forEach(node => node.hidden = !key);
  const changing = !state.editing || form.elements.changeCredential.checked;
  form.querySelectorAll(".credential").forEach(node => {
    node.style.opacity = changing ? "1" : ".42";
    node.querySelectorAll("input, textarea").forEach(input => input.disabled = !changing);
  });
}

function openForm(server = null) {
  state.editing = server;
  form.reset();
  $("#form-error").hidden = true;
  $("#dialog-title").textContent = server ? "Edit server" : "Add server";
  form.querySelector(".change-credential").hidden = !server;
  form.querySelector(".forget-key").hidden = !server?.hostFingerprint;
  if (server) {
    for (const field of ["name", "host", "port", "username", "authType", "tags", "notes"]) {
      form.elements[field].value = server[field] ?? "";
    }
    form.elements.enabled.checked = server.enabled;
    form.elements.changeCredential.checked = false;
  } else {
    form.elements.port.value = 22;
    form.elements.enabled.checked = true;
    form.elements.authType.value = "password";
  }
  updateCredentialFields();
  dialog.showModal();
  setTimeout(() => form.elements.name.focus(), 50);
}

async function saveServer(event) {
  event.preventDefault();
  const submitter = event.submitter;
  if (submitter?.value === "cancel") {
    dialog.close();
    return;
  }
  const data = new FormData(form);
  const editing = state.editing;
  const changeCredential = !editing || form.elements.changeCredential.checked;
  const payload = {
    name: data.get("name"), host: data.get("host"), port: Number(data.get("port")),
    username: data.get("username"), authType: data.get("authType"),
    password: changeCredential ? data.get("password") : "",
    privateKey: changeCredential ? data.get("privateKey") : "",
    keyPassphrase: changeCredential ? data.get("keyPassphrase") : "",
    tags: data.get("tags"), notes: data.get("notes"),
    enabled: form.elements.enabled.checked,
    keepCredentials: Boolean(editing && !changeCredential),
    forgetHostKey: form.elements.forgetHostKey?.checked || false
  };
  const errorBox = $("#form-error");
  const button = $("#save-server");
  button.disabled = true;
  button.textContent = "Saving…";
  try {
    if (editing) {
      await api(`/api/servers/${editing.id}`, {
        method: "PUT", body: JSON.stringify(payload),
        headers: { "If-Match": String(editing.revision) }
      });
    } else {
      await api("/api/servers", { method: "POST", body: JSON.stringify(payload) });
    }
    clearServerSecrets();
    dialog.close();
    notify(editing ? "Server updated" : "Server added");
    await load(false);
  } catch (error) {
    errorBox.textContent = error.message;
    errorBox.hidden = false;
  } finally {
    button.disabled = false;
    button.textContent = "Save server";
  }
}

async function checkServer(server, button) {
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    let result;
    try {
      result = await api(`/api/servers/${server.id}/check`, { method: "POST" });
    } catch (error) {
      if (!String(error.message).includes("host key is unapproved") ||
          !confirm(`${error.message}\n\nApprove and pin this SSH host key?`)) throw error;
      result = await api(`/api/servers/${server.id}/check?approveHostKey=true`, { method: "POST" });
    }
    notify(`${server.name} is online · ${result.check.latencyMs} ms · ${result.check.hostname || "hostname unavailable"}`);
    openServerDetails(server, result.check);
  } catch (error) {
    notify(`${server.name}: ${error.message}`, true);
  } finally {
    await load(false);
    button.disabled = false;
    button.textContent = "Check";
  }
}

async function deleteServer(server) {
  const archive = confirm(`Archive “${server.name}” instead of deleting it permanently?\n\nOK = archive (recommended)\nCancel = consider permanent deletion`);
  try {
    if (archive) {
      await api(`/api/servers/${server.id}/archive`, {
        method: "POST", body: "{}", headers: { "If-Match": String(server.revision) }
      });
      notify("Server archived");
    } else {
      const typed = prompt(`Permanent deletion cannot be undone. Type the exact server name:\n${server.name}`);
      if (typed !== server.name) return;
      await api(`/api/servers/${server.id}`, {
        method: "DELETE", body: JSON.stringify({ name: typed })
      });
      notify("Server deleted permanently");
    }
    await load(false);
  } catch (error) {
    notify(error.message, true);
  }
}

function notify(message, isError = false) {
  toast.textContent = message;
  toast.className = `toast show${isError ? " error" : ""}`;
  clearTimeout(notify.timer);
  notify.timer = setTimeout(() => toast.className = "toast", 3600);
}

list.addEventListener("click", event => {
  const button = event.target.closest("[data-action]");
  if (!button) return;
  const row = button.closest("[data-id]");
  const server = state.servers.find(item => item.id === Number(row.dataset.id));
  if (!server) return;
  if (button.dataset.action === "details") openServerDetails(server);
  if (button.dataset.action === "edit") openForm(server);
  if (button.dataset.action === "check") checkServer(server, button);
  if (button.dataset.action === "delete") deleteServer(server);
});
detailsDialog.addEventListener("click", event => {
  const close = event.target.closest("[data-details-close]");
  if (close) {
    detailsDialog.close();
    return;
  }
  const tab = event.target.closest("[data-details-tab]");
  if (tab) {
    loadDetailsTab(tab.dataset.detailsTab);
    return;
  }
  if (event.target.closest("[data-details-refresh]")) {
    loadDetailsTab(state.details.tab, true);
    return;
  }
  if (event.target.closest("[data-show-failed-services]")) {
    state.details.services = null;
    loadDetailsTab("services", true).then(() => {
      const stateSelect = $("#service-state");
      if (stateSelect) {
        stateSelect.value = "failed";
        state.details.services = null;
        loadDetailsTab("services", true);
      }
    });
  }
  if (event.target.closest("[data-services-failed-only]")) {
    const stateSelect = $("#service-state");
    if (stateSelect) stateSelect.value = "failed";
    state.details.services = null;
    loadDetailsTab("services", true);
  }
  if (event.target.closest("[data-export-report]")) exportServerReport();
	const discover = event.target.closest("[data-discover-now]");
	if (discover) {
	  discover.disabled = true; discover.textContent = "Discovering…";
	  api(`/api/servers/${state.details.server.id}/discover`, { method: "POST", body: "{}" }).then(result => {
		state.details.intelligence = null; state.details.serviceInventory = null; state.details.packages = null; state.details.relationships = null;
		notify(`Discovery ${result.result.run.overallOutcome}`); return loadDetailsTab("discovery", true);
	  }).catch(error => notify(error.message, true)).finally(() => { discover.disabled = false; discover.textContent = "Discover Now"; });
	  return;
	}
	const more = event.target.closest("[data-inventory-more]");
	if (more) {
	  const kind = more.dataset.inventoryMore; const key = kind === "packages" ? "packages" : "serviceInventory";
	  const current = state.details[key];
	  api(`/api/servers/${state.details.server.id}/inventory/${kind}?limit=200&after=${current.next}`).then(next => { state.details[key] = { items: [...current.items, ...next.items], next: next.next, more: next.more }; renderDetails(); }).catch(error => notify(error.message, true));
	  return;
	}
  if (event.target.closest("#service-apply")) {
    state.details.services = null;
    loadDetailsTab("services", true);
    return;
  }
  if (event.target.closest("#logs-apply")) {
    state.details.logs = null;
    loadDetailsTab("logs", true);
  }
	const refreshEvidence = event.target.closest("[data-refresh-log-intelligence]");
	if (refreshEvidence) {
	  refreshEvidence.disabled = true;
	  api(`/api/servers/${state.details.server.id}/log-intelligence/refresh`, { method: "POST", body: "{}" })
	    .then(() => { state.details.logIntelligence = null; notify("Persistent log evidence refreshed."); return loadDetailsTab("log-intelligence", true); })
	    .catch(error => notify(error.message, true)).finally(() => { refreshEvidence.disabled = false; });
	}
});
detailsDialog.addEventListener("submit", event => {
	if (!event.target.matches("#reasoning-form")) return;
	event.preventDefault(); const button=event.target.querySelector("button"); const objective=new FormData(event.target).get("objective"); button.disabled=true; button.textContent="Analyzing…";
	api(`/api/servers/${state.details.server.id}/reasoning`, {method:"POST",body:JSON.stringify({objective})}).then(()=>{state.details.reasoning=null;notify("Reasoning completed.");return loadDetailsTab("reasoning",true)}).catch(error=>notify(error.message,true)).finally(()=>{button.disabled=false;button.textContent="Analyze bounded evidence"});
});
detailsDialog.addEventListener("submit", event => {
	if (!event.target.matches("#discovery-schedule-form")) return;
	event.preventDefault();
	const form = new FormData(event.target), button = event.target.querySelector("button");
	button.disabled = true;
	api(`/api/servers/${state.details.server.id}/discovery-schedule`, { method: "PUT", body: JSON.stringify({ enabled: form.get("enabled") === "on", intervalSeconds: Number(form.get("intervalSeconds")), revision: Number(form.get("revision")) }) })
	  .then(result => { state.details.discoverySchedule = result; notify("Discovery schedule updated."); renderDetails(); })
	  .catch(error => notify(error.message, true)).finally(() => { button.disabled = false; });
});
detailsDialog.addEventListener("change", event => {
	if (event.target.matches("#metrics-range")) {
		state.details.metricsRange = event.target.value;
		state.details.history = null;
		loadDetailsTab("history", true);
	}
	if (event.target.matches("#history-table-toggle")) {
		state.details.historyTable = event.target.checked;
		renderDetails();
	}
});
detailsDialog.addEventListener("input", event => {
	if (!event.target.matches("#inventory-search")) return;
	const query = event.target.value.trim().toLowerCase();
	detailsContent.querySelectorAll("[data-inventory-text]").forEach(row => row.hidden = query && !row.dataset.inventoryText.includes(query));
});
detailsDialog.addEventListener("close", () => {
	if (state.details.historyRequest) state.details.historyRequest.abort();
  state.details = { server: null, tab: "overview", status: null, services: null, failedServices: null, logs: null, history: null, intelligence: null, serviceInventory: null, packages: null, reasoning: null, logIntelligence: null, relationships: null, discoverySchedule: null, metricsRange: "24h", historyTable: false, historyRequest: null };
  detailsContent.innerHTML = `<div class="details-state">Select a server to load details.</div>`;
});

async function exportServerReport() {
  const server = state.details.server;
  if (!server) return;
  try {
    const report = await api(`/api/servers/${server.id}/report`);
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `infraforge-server-${server.id}-report.json`;
    link.click();
    URL.revokeObjectURL(url);
    notify("Server report exported.");
  } catch (error) {
    notify(error.message, true);
  }
}

const administrationEndpoints = {
  users: "/api/users?limit=100", tokens: "/api/tokens?limit=100", oauth: "/api/oauth-clients?limit=100", roles: "/api/roles?limit=100",
  groups: "/api/server-groups?limit=100", profiles: "/api/credential-profiles?limit=100", policies: "/api/policies?limit=100",
  approvals: "/api/approvals?limit=100", monitors: "/api/monitors?limit=100",
  jobs: "/api/jobs?limit=100", alertRules: "/api/alert-rules?limit=100", alerts: "/api/alerts?limit=100", webhooks: "/api/webhooks?limit=100", audit: "/api/audit?limit=100"
};

function administrationForm(tab) {
  if (tab === "users") return `<form class="admin-form" data-admin-create="users"><label>Username<input name="username" required maxlength="80"></label><label>Display name<input name="displayName" maxlength="120"></label><label>Password<input name="password" type="password" minlength="14" required autocomplete="new-password"></label><label>Role<select name="role"><option>viewer</option><option>operator</option><option>auditor</option><option>administrator</option></select></label><div class="wide"><button class="button button-primary">Create user</button></div></form>`;
  if (tab === "tokens") return `<form class="admin-form" data-admin-create="tokens"><label>Name<input name="name" required maxlength="100"></label><label>Expires in days<input name="expiresInDays" type="number" min="1" max="365" value="30"></label><label class="wide">Permissions<input name="permissions" value="servers.read,operations.read,jobs.read"></label><label>Server IDs<input name="serverIds" placeholder="1,2"></label><label>Source CIDRs<input name="sourceCidrs" placeholder="10.0.0.0/8"></label><div class="wide"><button class="button button-primary">Create token</button></div></form>`;
  if (tab === "roles") return `<form class="admin-form" data-admin-create="roles"><label>Name<input name="name" required maxlength="80"></label><label>Description<input name="description" maxlength="300"></label><label class="wide">Permissions<input name="permissions" required placeholder="servers.read,jobs.read"></label><div class="wide"><button class="button button-primary">Create custom role</button></div></form>`;
  if (tab === "groups") return `<form class="admin-form" data-admin-create="groups"><label>Name<input name="name" required maxlength="80"></label><label>Description<input name="description" maxlength="300"></label><label class="wide">Server IDs<input name="serverIds" placeholder="1,2,3"></label><div class="wide"><button class="button button-primary">Create server group</button></div></form>`;
  if (tab === "profiles") return `<form class="admin-form" data-admin-create="profiles"><label>Name<input name="name" required maxlength="100"></label><label>Description<input name="description" maxlength="300"></label><label>Authentication<select name="authType"><option value="password">Password</option><option value="private_key">Private key</option><option value="ssh_agent">SSH agent</option><option value="ssh_certificate">SSH certificate</option></select></label><label>Secret source<select name="sourceType"><option value="encrypted">Encrypted vault</option><option value="ssh_agent">SSH_AUTH_SOCK agent</option><option value="environment">Protected environment reference</option><option value="protected_file">Protected file</option></select></label><label class="wide">Source reference<input name="sourceRef" placeholder="INFRAFORGE_SECRET_NAME or absolute path"></label><label>Password<input name="password" type="password" autocomplete="new-password"></label><label class="wide">Private key<textarea name="privateKey" rows="5" spellcheck="false"></textarea></label><label class="wide">OpenSSH user certificate<textarea name="certificate" rows="3" spellcheck="false"></textarea></label><label class="wide">Key passphrase<input name="keyPassphrase" type="password" autocomplete="new-password"></label><div class="wide"><button class="button button-primary">Create credential profile</button></div></form>`;
  if (tab === "policies") return `<form class="admin-form" data-admin-create="policies"><label>Name<input name="name" required></label><label>Effect<select name="effect"><option>deny</option><option>allow</option></select></label><label>Operation<input name="operation" value="server_run" required></label><label>Risk<select name="risk"><option>read</option><option>change</option><option>destructive</option></select></label><label>Actor scope<input name="actorScope" value="*"></label><label>Server scope<input name="serverScope" value="*"></label><label class="wide">Allowed executable<input name="executable"></label><label class="wide"><span class="check-row"><input name="approvalRequired" type="checkbox" checked> Human approval required</span></label><div class="wide"><button class="button button-primary">Create policy</button></div></form>`;
  if (tab === "monitors") return `<form class="admin-form" data-admin-create="monitors"><label>Name<input name="name" required></label><label>Server ID<input name="targetId" type="number" min="1" required></label><label>Schedule<select name="scheduleKind"><option value="interval">Interval</option><option value="cron">Cron</option></select></label><label>Value<input name="scheduleValue" value="60s" required></label><label>Timezone<input name="timezone" value="UTC"></label><label>Timeout seconds<input name="timeoutSeconds" type="number" min="1" max="300" value="30"></label><div class="wide"><button class="button button-primary">Create monitor</button></div></form>`;
  if (tab === "jobs") return `<form class="admin-form" data-admin-create="jobs"><label>Name<input name="name" required></label><label>Server ID<input name="serverId" type="number" min="1" required></label><label>Type<select name="jobType"><option value="health_check">Health check</option><option value="command">Structured command</option></select></label><label>Executable<input name="executable" placeholder="/usr/bin/systemctl"></label><label class="wide">Arguments<input name="arguments" placeholder="is-active nginx.service"></label><div class="wide"><button class="button button-primary">Submit durable job</button></div></form>`;
  if (tab === "alertRules") return `<form class="admin-form" data-admin-create="alertRule"><label>Name<input name="name" required></label><label>Kind<select name="kind"><option value="failures">Repeated failures</option><option value="state_change">State change</option><option value="latency">Latency</option><option value="disk">Disk usage</option></select></label><label>Monitor ID<input name="monitorId" type="number" min="1" required></label><label>Threshold<input name="threshold" type="number" step="any" value="1"></label><label>Failure count<input name="failureCount" type="number" min="1" value="1"></label><div class="wide"><button class="button button-primary">Create alert rule</button></div></form>`;
  if (tab === "webhooks") return `<form class="admin-form" data-admin-create="webhook"><label>Name<input name="name" required></label><label>Destination<select name="type"><option value="generic">Generic signed webhook</option><option value="slack">Slack incoming webhook</option></select></label><label>HTTPS URL<input name="url" type="url" required></label><label class="wide">Signing secret<input name="secret" type="password" required autocomplete="new-password"></label><div class="wide"><button class="button button-primary">Add alert destination</button></div></form>`;
  return "";
}

function adminItems(tab, data) {
  const keys = { users:"users",tokens:"tokens",oauth:"clients",roles:"roles",groups:"groups",profiles:"profiles",policies:"policies",approvals:"approvals",monitors:"monitors",jobs:"jobs",alertRules:"rules",alerts:"alerts",webhooks:"webhooks",audit:"events" };
  return data?.[keys[tab]] || [];
}

function renderAdministration() {
  const tab = state.administration.tab, items = adminItems(tab, state.administration.data);
  const cards = items.map(item => {
    const title = item.username || item.name || item.summary || item.action || `${tab.slice(0,-1) || "item"} #${item.id}`;
    const safe = JSON.stringify(item, null, 2);
    const approval = tab === "approvals" && item.status === "pending" && can("operations.approve") ? `<button class="button button-primary" data-approval-decision="approve" data-id="${item.id}">Approve</button> <button class="button button-quiet" data-approval-decision="deny" data-id="${item.id}">Deny</button>` : "";
    const revoke = tab === "tokens" && !item.revokedAt ? `<button class="button button-primary" data-rotate-token="${item.id}">Rotate</button> <button class="button button-quiet" data-revoke-token="${item.id}">Revoke</button>` : "";
    const oauthRevoke = tab === "oauth" && !item.revokedAt ? `<button class="button button-quiet" data-revoke-oauth="${escapeHTML(item.clientId)}">Revoke client and tokens</button>` : "";
    const runs = tab === "jobs" ? `<button class="button button-quiet" data-job-runs="${item.id}">View runs</button><button class="button button-quiet" data-job-version="${item.id}">New immutable version</button>` : "";
    const editable = ["users","roles","groups","policies","monitors","alertRules","webhooks"].includes(tab) && !(tab === "roles" && item.builtin) ? `<button class="button button-quiet" data-admin-edit="${item.id}">Edit</button>` : "";
    const removable = ["roles","groups","profiles","policies","monitors","alertRules","webhooks"].includes(tab) && !(tab === "roles" && item.builtin) ? `<button class="button button-danger" data-admin-delete="${item.id}">Delete</button>` : "";
    return `<article class="admin-card"><h3>${escapeHTML(title)}</h3><pre>${escapeHTML(safe)}</pre>${approval}${revoke}${oauthRevoke}${runs}${editable}${removable}<div data-job-run-list="${item.id}"></div></article>`;
  }).join("");
  const more = state.administration.data?.more ? `<button class="button button-quiet" data-admin-more="${state.administration.data.nextCursor}">Load more</button>` : "";
  administrationContent.innerHTML = `${administrationForm(tab)}<div class="admin-toolbar"><strong>${items.length} ${escapeHTML(tab)}</strong><span class="subtle">Results are permission-filtered and cursor-paginated.</span>${more}</div><div class="admin-grid">${cards || `<div class="details-state">No ${escapeHTML(tab)} found.</div>`}</div>`;
}

async function loadAdministration(tab = state.administration.tab, cursor = 0, append = false) {
  state.administration.tab = tab;
  administrationDialog.querySelectorAll("[data-admin-tab]").forEach(button => button.classList.toggle("active", button.dataset.adminTab === tab));
  administrationContent.innerHTML = `<div class="details-state"><span class="spinner"></span> Loading ${escapeHTML(tab)}&hellip;</div>`;
  try {
    const separator = administrationEndpoints[tab].includes("?") ? "&" : "?";
    const next = await api(`${administrationEndpoints[tab]}${cursor ? `${separator}cursor=${encodeURIComponent(cursor)}` : ""}`);
    if (append) {
      const key = { users:"users",tokens:"tokens",oauth:"clients",roles:"roles",groups:"groups",profiles:"profiles",policies:"policies",approvals:"approvals",monitors:"monitors",jobs:"jobs",alertRules:"rules",alerts:"alerts",webhooks:"webhooks",audit:"events" }[tab];
      next[key] = [...adminItems(tab, state.administration.data), ...(next[key] || [])];
    }
    state.administration.data = next;
    renderAdministration();
  }
  catch (error) { administrationContent.innerHTML = detailError(error); }
}

function csv(value) { return String(value || "").split(",").map(item => item.trim()).filter(Boolean); }
function ids(value) { return csv(value).map(Number).filter(value => Number.isInteger(value) && value > 0); }

async function submitAdministrationForm(form) {
  const values = Object.fromEntries(new FormData(form)); const kind = form.dataset.adminCreate;
  let path, body;
  if (kind === "users") { path="/api/users"; body={username:values.username,displayName:values.displayName,password:values.password,role:values.role}; }
  if (kind === "tokens") { path="/api/tokens"; body={name:values.name,expiresInDays:Number(values.expiresInDays),permissions:csv(values.permissions),serverIds:ids(values.serverIds),sourceCidrs:csv(values.sourceCidrs),maxConcurrency:4}; }
  if (kind === "roles") { path="/api/roles"; body={name:values.name,description:values.description,permissions:csv(values.permissions)}; }
  if (kind === "groups") { path="/api/server-groups"; body={name:values.name,description:values.description,serverIds:ids(values.serverIds)}; }
  if (kind === "profiles") { path="/api/credential-profiles"; body={name:values.name,description:values.description,authType:values.authType,sourceType:values.sourceType,sourceRef:values.sourceRef,password:values.password,privateKey:values.privateKey,certificate:values.certificate,keyPassphrase:values.keyPassphrase}; }
  if (kind === "policies") { path="/api/policies"; body={name:values.name,effect:values.effect,operation:values.operation,risk:values.risk,actorScope:values.actorScope,serverScope:values.serverScope,executable:values.executable,approvalRequired:form.elements.approvalRequired.checked}; }
  if (kind === "monitors") { path="/api/monitors"; body={name:values.name,targetType:"server",targetId:Number(values.targetId),scheduleKind:values.scheduleKind,scheduleValue:values.scheduleValue,timezone:values.timezone,timeoutSeconds:Number(values.timeoutSeconds)}; }
  if (kind === "jobs") { path="/api/jobs"; body={name:values.name,jobType:values.jobType,serverId:Number(values.serverId),spec:{executable:values.executable,arguments:String(values.arguments||"").split(/\s+/).filter(Boolean),timeoutSeconds:60,maxRetries:0,risk:values.jobType==="health_check"?"read":"change"}}; }
  if (kind === "alertRule") { path="/api/alert-rules"; body={name:values.name,monitorId:Number(values.monitorId),kind:values.kind,threshold:Number(values.threshold),failureCount:Number(values.failureCount)}; }
  if (kind === "webhook") { path="/api/webhooks"; body={name:values.name,type:values.type,url:values.url,secret:values.secret}; }
  try { const result=await api(path,{method:"POST",body:JSON.stringify(body)}); form.reset(); if(result?.secret) window.prompt("Copy this token now. It will not be shown again:",result.secret); notify(`${kind} created`); await loadAdministration(); }
  catch(error){ notify(error.message,true); }
  finally { for (const name of ["password","privateKey","certificate","keyPassphrase","secret"]) if(form.elements[name]) form.elements[name].value=""; }
}
async function editAdministrationItem(id) {
  const tab = state.administration.tab;
  const item = adminItems(tab, state.administration.data).find(candidate => candidate.id === id);
  if (!item) return;
  const editable = tab === "users" ? {revision:item.revision,displayName:item.displayName,enabled:item.enabled,roles:item.roles,password:""} :
    tab === "roles" ? {name:item.name,description:item.description,permissions:item.permissions} :
    tab === "groups" ? {revision:item.revision,name:item.name,description:item.description,serverIds:item.serverIds} :
    tab === "policies" ? {revision:item.revision,policy:item} :
    tab === "monitors" ? {revision:item.revision,monitor:item} :
    tab === "alertRules" ? item :
    tab === "webhooks" ? {revision:item.revision,name:item.name,type:item.type,url:item.url,enabled:item.enabled,secret:""} : null;
  if (!editable) return;
  const raw = window.prompt("Edit the bounded JSON fields. Leave secret/password empty to retain it.", JSON.stringify(editable, null, 2));
  if (!raw) return;
  try {
    const body = JSON.parse(raw);
    const paths = {users:"users",roles:"roles",groups:"server-groups",policies:"policies",monitors:"monitors",alertRules:"alert-rules",webhooks:"webhooks"};
    await api("/api/" + paths[tab] + "/" + id, {method:"PUT", body:JSON.stringify(body)});
    if (body.password) body.password = "";
    if (body.secret) body.secret = "";
    await loadAdministration();
    notify(tab.slice(0,-1) + " updated");
  } catch (error) { notify(error.message, true); }
}
$("#add-server").addEventListener("click", () => openForm());
$("#open-administration").addEventListener("click", () => { administrationDialog.showModal(); loadAdministration("users"); });
administrationDialog.addEventListener("click", event => {
  if (event.target.closest("[data-admin-close]")) { administrationDialog.close(); return; }
  const tab=event.target.closest("[data-admin-tab]"); if(tab){loadAdministration(tab.dataset.adminTab);return;}
  if(event.target.closest("[data-admin-refresh]")){loadAdministration();return;}
  const more=event.target.closest("[data-admin-more]");if(more){loadAdministration(state.administration.tab,Number(more.dataset.adminMore),true);return;}
  const decision=event.target.closest("[data-approval-decision]");if(decision){api(`/api/approvals/${decision.dataset.id}/decision`,{method:"POST",body:JSON.stringify({decision:decision.dataset.approvalDecision,comment:"Admin console decision"})}).then(()=>loadAdministration()).catch(error=>notify(error.message,true));return;}
  const revoke=event.target.closest("[data-revoke-token]");if(revoke){api(`/api/tokens/${revoke.dataset.revokeToken}`,{method:"DELETE"}).then(()=>loadAdministration()).catch(error=>notify(error.message,true));}
  const rotate=event.target.closest("[data-rotate-token]");if(rotate){api(`/api/tokens/${rotate.dataset.rotateToken}/rotate`,{method:"POST",body:"{}"}).then(result=>{window.prompt("Copy this replacement token now. It will not be shown again:",result.secret);return loadAdministration();}).catch(error=>notify(error.message,true));}
  const oauth=event.target.closest("[data-revoke-oauth]");if(oauth){api(`/api/oauth-clients/${encodeURIComponent(oauth.dataset.revokeOauth)}`,{method:"DELETE"}).then(()=>loadAdministration()).catch(error=>notify(error.message,true));}
  const runs=event.target.closest("[data-job-runs]");if(runs){const host=administrationContent.querySelector(`[data-job-run-list="${runs.dataset.jobRuns}"]`);host.innerHTML='<span class="spinner"></span>';api(`/api/jobs/${runs.dataset.jobRuns}/runs?limit=100`).then(result=>{host.innerHTML=(result.runs||[]).map(run=>`<button class="button button-quiet" data-job-run="${run.id}">#${run.id} ${escapeHTML(run.status)}</button>`).join(' ')||'<p class="subtle">No runs.</p>';}).catch(error=>{host.innerHTML=detailError(error);});return;}
  const version=event.target.closest("[data-job-version]");if(version){const item=adminItems("jobs",state.administration.data).find(job=>job.id===Number(version.dataset.jobVersion));const raw=window.prompt("Create a new immutable job version.",JSON.stringify({spec:{executable:"",arguments:[],timeoutSeconds:60,maxRetries:0,risk:"read"},controls:{canaryCount:0,batchSize:1,stopOnFailure:true},approvalId:0},null,2));if(raw)api("/api/jobs/"+item.id+"/versions",{method:"POST",headers:{"If-Match":"\""+item.revision+"\""},body:raw}).then(()=>loadAdministration()).catch(error=>notify(error.message,true));return;}
  const run=event.target.closest("[data-job-run]");if(run){api(`/api/job-runs/${run.dataset.jobRun}?output=1`).then(result=>{const safe={...result,stdout:result.stdout||"",stderr:result.stderr||""};window.alert(JSON.stringify(safe,null,2));}).catch(error=>notify(error.message,true));}
  const remove=event.target.closest("[data-admin-delete]");if(remove){const paths={roles:"roles",groups:"server-groups",profiles:"credential-profiles",policies:"policies",monitors:"monitors",alertRules:"alert-rules",webhooks:"webhooks"};if(window.confirm(`Delete this ${state.administration.tab.slice(0,-1)}?`))api(`/api/${paths[state.administration.tab]}/${remove.dataset.adminDelete}`,{method:"DELETE"}).then(()=>loadAdministration()).catch(error=>notify(error.message,true));return;}
  const edit=event.target.closest("[data-admin-edit]");if(edit){editAdministrationItem(Number(edit.dataset.adminEdit));return;}
});
administrationDialog.addEventListener("submit",event=>{const adminForm=event.target.closest("[data-admin-create]");if(!adminForm)return;event.preventDefault();submitAdministrationForm(adminForm);});
administrationDialog.addEventListener("close",()=>{administrationContent.innerHTML="";state.administration.data=null;});
$("#empty-add").addEventListener("click", () => openForm());
$("#refresh").addEventListener("click", () => load());
$("#search").addEventListener("input", event => { state.query = event.target.value.trim(); renderServers(); });
$("#copy-endpoint").addEventListener("click", async () => {
  await navigator.clipboard.writeText(`${location.origin}/mcp`);
  notify("MCP endpoint copied");
});
form.elements.authType.addEventListener("change", updateCredentialFields);
form.elements.changeCredential.addEventListener("change", updateCredentialFields);
form.addEventListener("submit", saveServer);
dialog.querySelectorAll("[data-dialog-close]").forEach(button => {
  button.addEventListener("click", () => dialog.close());
});
dialog.addEventListener("click", event => {
  if (event.target === dialog) dialog.close();
});
dialog.addEventListener("close", clearServerSecrets);

$("#login-form").addEventListener("submit", login);

// Phase 8 & Phase 9 Control Plane UI Components
const actionCenterDialog = $("#action-center-dialog");
const incidentCenterDialog = $("#incident-center-dialog");
const autonomyControlDialog = $("#autonomy-control-dialog");
const maintenanceWindowsDialog = $("#maintenance-windows-dialog");

$("#open-actions")?.addEventListener("click", () => openActionCenter());
$("#open-incidents")?.addEventListener("click", () => openIncidentCenter());
$("#open-autonomy")?.addEventListener("click", () => openAutonomyControl());
$("#open-maintenance-windows")?.addEventListener("click", () => openMaintenanceWindows());

document.querySelectorAll("[data-actions-close]").forEach(b => b.addEventListener("click", () => actionCenterDialog?.close()));
document.querySelectorAll("[data-incidents-close]").forEach(b => b.addEventListener("click", () => incidentCenterDialog?.close()));
document.querySelectorAll("[data-autonomy-close]").forEach(b => b.addEventListener("click", () => autonomyControlDialog?.close()));
document.querySelectorAll("[data-maintenance-close]").forEach(b => b.addEventListener("click", () => maintenanceWindowsDialog?.close()));

async function openActionCenter() {
  if (!actionCenterDialog) return;
  actionCenterDialog.showModal();
  await renderActionCenter();
}

async function renderActionCenter() {
  const container = $("#action-center-content");
  if (!container) return;
  container.innerHTML = `<div class="details-state">Loading action requests...</div>`;
  try {
    const res = await api("/api/servers/0/actions?limit=50");
    const catalogRes = await api("/api/actions/catalog");
    const actions = res.actions || [];
    const catalog = catalogRes.catalog || [];

    let html = `<div style="margin-bottom:1rem;display:flex;gap:1rem;align-items:center;">
      <strong>Action Requests (${actions.length})</strong>
      <button class="button button-quiet" onclick="renderActionCenter()">↻ Refresh</button>
    </div>`;

    if (actions.length === 0) {
      html += `<p class="subtle">No action requests found.</p>`;
    } else {
      html += `<table class="admin-table"><thead><tr><th>ID</th><th>Server</th><th>Type</th><th>Risk</th><th>Status</th><th>Actions</th></tr></thead><tbody>`;
      for (const a of actions) {
        html += `<tr>
          <td><code>${escapeHTML(a.request_id || a.RequestID)}</code></td>
          <td>Server #${a.target?.server_id || a.Target?.ServerID}</td>
          <td><code>${escapeHTML(a.type || a.Type)}</code></td>
          <td><span class="badge">${escapeHTML(a.risk || a.Risk)}</span></td>
          <td><strong>${escapeHTML(a.status || "submitted")}</strong></td>
          <td style="display:flex;gap:0.5rem;">
            ${(a.status === 'submitted') ? `<button class="button button-quiet" onclick="approveActionReq('${escapeHTML(a.request_id || a.RequestID)}')">Approve</button><button class="button button-quiet" onclick="rejectActionReq('${escapeHTML(a.request_id || a.RequestID)}')">Reject</button>` : ''}
            ${(a.status === 'authorized') ? `<button class="button button-primary" onclick="executeActionReq('${escapeHTML(a.request_id || a.RequestID)}')">Execute</button>` : ''}
          </td>
        </tr>`;
      }
      html += `</tbody></table>`;
    }

    html += `<h3 style="margin-top:1.5rem;">Trusted Action Catalog</h3><div class="compact-list">`;
    for (const cat of catalog) {
      html += `<div style="padding:0.5rem;border:1px solid rgba(255,255,255,0.1);border-radius:4px;margin-bottom:0.5rem;">
        <strong>${escapeHTML(cat.display_name)}</strong> (<code>${escapeHTML(cat.action_type)}</code>)
        <div><small>${escapeHTML(cat.description)} | Risk: ${escapeHTML(cat.risk_level)} | Autonomous: ${cat.autonomous_eligible ? 'YES' : 'NO'}</small></div>
      </div>`;
    }
    html += `</div>`;

    container.innerHTML = html;
  } catch (err) {
    container.innerHTML = `<div class="form-error">${escapeHTML(err.message)}</div>`;
  }
}

async function approveActionReq(reqId) {
  try {
    await api(`/api/actions/${reqId}/approve`, { method: "POST", body: JSON.stringify({}) });
    notify("Action approved");
    renderActionCenter();
  } catch (err) {
    notify(err.message, "error");
  }
}

async function rejectActionReq(reqId) {
  const reason = prompt("Enter rejection reason:", "Rejected by operator");
  if (!reason) return;
  try {
    await api(`/api/actions/${reqId}/reject`, { method: "POST", body: JSON.stringify({ reason }) });
    notify("Action rejected");
    renderActionCenter();
  } catch (err) {
    notify(err.message, "error");
  }
}

async function executeActionReq(reqId) {
  try {
    await api(`/api/actions/${reqId}/execute`, { method: "POST", body: JSON.stringify({}) });
    notify("Action execution completed");
    renderActionCenter();
  } catch (err) {
    notify(err.message, "error");
  }
}

async function openIncidentCenter() {
  if (!incidentCenterDialog) return;
  incidentCenterDialog.showModal();
  await renderIncidentCenter();
}

async function renderIncidentCenter() {
  const container = $("#incident-center-content");
  if (!container) return;
  container.innerHTML = `<div class="details-state">Loading incidents...</div>`;
  try {
    const res = await api("/api/incidents");
    const incidents = res.incidents || [];
    let html = `<div style="margin-bottom:1rem;display:flex;gap:1rem;align-items:center;">
      <strong>Incidents (${incidents.length})</strong>
      <button class="button button-quiet" onclick="renderIncidentCenter()">↻ Refresh</button>
    </div>`;

    if (incidents.length === 0) {
      html += `<p class="subtle">No incidents recorded.</p>`;
    } else {
      html += `<table class="admin-table"><thead><tr><th>ID</th><th>Server</th><th>Resource</th><th>Severity</th><th>State</th><th>Attempts</th><th>Timeline</th></tr></thead><tbody>`;
      for (const inc of incidents) {
        html += `<tr>
          <td><code>${escapeHTML(inc.incident_id)}</code></td>
          <td>Server #${inc.server_id}</td>
          <td><code>${escapeHTML(inc.resource)}</code></td>
          <td><span class="badge">${escapeHTML(inc.severity)}</span></td>
          <td><strong>${escapeHTML(inc.state)}</strong></td>
          <td>${inc.autonomous_attempt_count}</td>
          <td><button class="button button-quiet" onclick="viewTimeline('${escapeHTML(inc.incident_id)}')">View Timeline</button></td>
        </tr>`;
      }
      html += `</tbody></table>`;
    }
    container.innerHTML = html;
  } catch (err) {
    container.innerHTML = `<div class="form-error">${escapeHTML(err.message)}</div>`;
  }
}

async function viewTimeline(incId) {
  try {
    const res = await api(`/api/incidents/${incId}/timeline`);
    const events = res.timeline || [];
    let msg = `Timeline for ${incId}:\n\n`;
    for (const ev of events) {
      msg += `[${ev.timestamp}] ${ev.actor_type.toUpperCase()}: ${ev.summary}\n`;
    }
    alert(msg);
  } catch (err) {
    notify(err.message, "error");
  }
}

async function openAutonomyControl() {
  if (!autonomyControlDialog) return;
  autonomyControlDialog.showModal();
  await renderAutonomyControl();
}

async function renderAutonomyControl() {
  const container = $("#autonomy-control-content");
  if (!container) return;
  container.innerHTML = `<div class="details-state">Loading autonomy configurations...</div>`;
  try {
    const serversRes = await api("/api/servers");
    const servers = serversRes.servers || [];

    let html = `<h3>Server Autonomy Modes</h3>
    <p class="subtle">Configure autonomy mode per server: OFF (default), SHADOW (audit without SSH mutation), ACTIVE (bounded autonomous execution).</p>
    <table class="admin-table"><thead><tr><th>Server ID</th><th>Name</th><th>Host</th><th>Autonomy Mode</th><th>Actions</th></tr></thead><tbody>`;

    for (const s of servers) {
      const modeRes = await api(`/api/servers/${s.id}/autonomy-mode`).catch(() => ({ autonomy_mode: 'off' }));
      const currentMode = modeRes.autonomy_mode || 'off';

      html += `<tr>
        <td>#${s.id}</td>
        <td><strong>${escapeHTML(s.name)}</strong></td>
        <td><code>${escapeHTML(s.host)}</code></td>
        <td><strong class="badge">${escapeHTML(currentMode.toUpperCase())}</strong></td>
        <td style="display:flex;gap:0.5rem;">
          <button class="button button-quiet" onclick="setAutonomyMode(${s.id}, 'off')">OFF</button>
          <button class="button button-quiet" onclick="setAutonomyMode(${s.id}, 'shadow')">SHADOW</button>
          <button class="button button-primary" onclick="setAutonomyMode(${s.id}, 'active')">ACTIVE</button>
          <button class="button button-quiet" onclick="resetAutonomySuspension(${s.id})">Reset Circuit Breaker</button>
        </td>
      </tr>`;
    }
    html += `</tbody></table>`;
    container.innerHTML = html;
  } catch (err) {
    container.innerHTML = `<div class="form-error">${escapeHTML(err.message)}</div>`;
  }
}

async function setAutonomyMode(serverId, mode) {
  if (mode === 'active') {
    if (!confirm(`Are you sure you want to activate ACTIVE autonomous remediation for server #${serverId}? Bounded mutations will execute automatically when safety gates pass.`)) return;
  }
  try {
    await api(`/api/servers/${serverId}/autonomy-mode`, { method: "PUT", body: JSON.stringify({ autonomy_mode: mode }) });
    notify(`Autonomy mode set to ${mode.toUpperCase()} for server #${serverId}`);
    renderAutonomyControl();
  } catch (err) {
    notify(err.message, "error");
  }
}

async function resetAutonomySuspension(serverId) {
  try {
    await api(`/api/servers/${serverId}/autonomy-reset`, { method: "POST", body: JSON.stringify({}) });
    notify(`Circuit breaker safety suspension reset for server #${serverId}`);
    renderAutonomyControl();
  } catch (err) {
    notify(err.message, "error");
  }
}

async function openMaintenanceWindows() {
  if (!maintenanceWindowsDialog) return;
  maintenanceWindowsDialog.showModal();
  await renderMaintenanceWindows();
}

async function renderMaintenanceWindows() {
  const container = $("#maintenance-windows-content");
  if (!container) return;
  container.innerHTML = `<div class="details-state">Loading maintenance windows...</div>`;
  try {
    const res = await api("/api/maintenance-windows");
    const windows = res.maintenance_windows || [];

    let html = `<div style="margin-bottom:1rem;display:flex;gap:1rem;align-items:center;">
      <strong>Scheduled Maintenance Windows (${windows.length})</strong>
      <button class="button button-quiet" onclick="renderMaintenanceWindows()">↻ Refresh</button>
    </div>`;

    if (windows.length === 0) {
      html += `<p class="subtle">No maintenance windows configured.</p>`;
    } else {
      html += `<table class="admin-table"><thead><tr><th>ID</th><th>Server</th><th>Name</th><th>Start Time</th><th>End Time</th><th>Timezone</th><th>Actions</th></tr></thead><tbody>`;
      for (const w of windows) {
        html += `<tr>
          <td><code>${escapeHTML(w.window_id)}</code></td>
          <td>Server #${w.server_id}</td>
          <td><strong>${escapeHTML(w.name)}</strong></td>
          <td>${escapeHTML(w.start_time)}</td>
          <td>${escapeHTML(w.end_time)}</td>
          <td>${escapeHTML(w.timezone)}</td>
          <td><button class="button button-quiet" onclick="deleteMaintenanceWindow('${escapeHTML(w.window_id)}')">Delete</button></td>
        </tr>`;
      }
      html += `</tbody></table>`;
    }

    html += `<h4 style="margin-top:1.5rem;">Add Maintenance Window</h4>
    <form id="create-mw-form" style="display:grid;grid-template-columns:1fr 1fr;gap:0.5rem;margin-top:0.5rem;">
      <label><span>Server ID</span><input name="server_id" type="number" required value="1"></label>
      <label><span>Window Name</span><input name="name" required placeholder="Weekly Maintenance"></label>
      <label><span>Start Time (UTC)</span><input name="start_time" type="datetime-local" required></label>
      <label><span>End Time (UTC)</span><input name="end_time" type="datetime-local" required></label>
      <button class="button button-primary" type="submit" style="grid-column:span 2;">Save Maintenance Window</button>
    </form>`;

    container.innerHTML = html;

    $("#create-mw-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const payload = {
        server_id: Number(fd.get("server_id")),
        name: fd.get("name"),
        start_time: new Date(fd.get("start_time")).toISOString(),
        end_time: new Date(fd.get("end_time")).toISOString(),
        timezone: "UTC"
      };
      try {
        await api("/api/maintenance-windows", { method: "POST", body: JSON.stringify(payload) });
        notify("Maintenance window created");
        renderMaintenanceWindows();
      } catch (err) {
        notify(err.message, "error");
      }
    });
  } catch (err) {
    container.innerHTML = `<div class="form-error">${escapeHTML(err.message)}</div>`;
  }
}

async function deleteMaintenanceWindow(windowId) {
  try {
    await api(`/api/maintenance-windows/${windowId}`, { method: "DELETE" });
    notify("Maintenance window deleted");
    renderMaintenanceWindows();
  } catch (err) {
    notify(err.message, "error");
  }
}

async function bootstrapUI() {
  try {
    const result = await api("/api/auth/me");
    showApplication(result.actor);
    await load();

    // Check SPA path routing
    const path = window.location.pathname;
    if (path === "/actions") openActionCenter();
    else if (path === "/incidents") openIncidentCenter();
    else if (path === "/autonomy") openAutonomyControl();
    else if (path === "/maintenance-windows") openMaintenanceWindows();
  } catch {
    showLogin();
  }
}

bootstrapUI();
setInterval(() => { if (state.actor) load(false); }, 30000);

"use strict";

const $ = (id) => document.getElementById(id);

const PAGE_LABELS = {
  overview: "Security Overview",
  identity: "Device Identity",
  boot: "Trusted Boot",
  ota: "OTA Management",
  auth: "Device Authentication",
  testing: "Security Testing",
  events: "Event Logs",
};

const EVENT_COLORS = {
  identity: "#3b82f6",
  boot: "#8b5cf6",
  authentication: "#22c55e",
  update: "#f59e0b",
  lifecycle: "#38bdf8",
};

const state = {
  status: {},
  identity: {},
  stages: {},
  ota: {},
  packages: [],
  events: [],
  authHistory: [],
  lastAuth: null,
  lastBoot: null,
  eventFilters: { search: "", category: "", result: "" },
};

function escapeHtml(value) {
  return String(value === null || value === undefined ? "" : value).replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[ch]);
}

function shorten(value, max = 88) {
  const text = String(value === null || value === undefined ? "" : value);
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function formatTime(timestamp) {
  if (!timestamp) return "—";
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return String(timestamp).slice(11, 19) || "—";
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function formatDateTime(timestamp) {
  if (!timestamp) return "—";
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return String(timestamp);
  return date.toLocaleString([], { dateStyle: "short", timeStyle: "medium" });
}

async function api(path, options = {}) {
  const opts = { headers: { "Content-Type": "application/json" }, ...options };
  if (opts.body && typeof opts.body !== "string") opts.body = JSON.stringify(opts.body);
  const response = await fetch(path, opts);
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try {
      const data = await response.json();
      if (data.detail) detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch (_) { /* keep HTTP status */ }
    throw new Error(detail);
  }
  return response.status === 204 ? null : response.json();
}

function showError(message) {
  const box = $("global-error");
  box.textContent = `Request failed: ${message}`;
  box.hidden = false;
  notify(message, "error");
}

function clearError() {
  const box = $("global-error");
  box.textContent = "";
  box.hidden = true;
}

let toastTimer = null;
function notify(message, kind = "success") {
  const toast = $("toast");
  toast.textContent = message;
  toast.className = `toast ${kind}`;
  toast.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toast.hidden = true; }, 3600);
}

function confirmAction(message) {
  return new Promise((resolve) => {
    const modal = $("modal");
    $("modal-message").textContent = message;
    modal.hidden = false;
    const done = (answer) => {
      modal.hidden = true;
      $("modal-confirm").removeEventListener("click", yes);
      $("modal-cancel").removeEventListener("click", no);
      resolve(answer);
    };
    const yes = () => done(true);
    const no = () => done(false);
    $("modal-confirm").addEventListener("click", yes);
    $("modal-cancel").addEventListener("click", no);
  });
}

function badge(value, noneText = "NOT CHECKED") {
  if (value === true) return { text: "PASS", cls: "green" };
  if (value === false) return { text: "FAIL", cls: "red" };
  return { text: noneText, cls: "neutral" };
}

function setStatus(element, text, cls) {
  if (!element) return;
  const base = element.classList.contains("flow-status") ? "flow-status" : "status-pill";
  element.textContent = text;
  element.className = `${base} ${cls}`;
}

function latestEvent(category, action = null) {
  for (let i = state.events.length - 1; i >= 0; i -= 1) {
    const event = state.events[i];
    if (event.category === category && (!action || event.action === action)) return event;
  }
  return null;
}

function setPage(page, updateHash = true) {
  if (!PAGE_LABELS[page]) return;
  document.querySelectorAll(".page").forEach((section) => {
    section.classList.toggle("active", section.id === `page-${page}`);
  });
  document.querySelectorAll(".nav-item").forEach((item) => {
    item.classList.toggle("active", item.dataset.page === page);
  });
  $("page-title").textContent = PAGE_LABELS[page];
  $("current-page-label").textContent = PAGE_LABELS[page];
  if (updateHash && window.location.hash !== `#${page}`) window.location.hash = page;
  if (window.innerWidth <= 900) $("app-shell").classList.remove("mobile-open");
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function derivedBootDecision() {
  const stages = state.stages || {};
  const names = ["bootloader", "kernel", "filesystem"];
  const failedStage = names.find((name) => stages[name]?.trusted === false);
  const lifecycleEvent = latestEvent("lifecycle", "boot_decision");
  if (failedStage) {
    return { text: "BOOT_STOPPED", cls: "red", reason: stages[failedStage]?.reason || "VERIFICATION_FAILED" };
  }
  if (names.every((name) => stages[name]?.trusted === true)) {
    return { text: "BOOT_ALLOWED", cls: "green", reason: lifecycleEvent?.reason || "ALL_CHECKS_PASSED" };
  }
  if (state.lastBoot) {
    return {
      text: state.lastBoot.success ? "BOOT_ALLOWED" : "BOOT_STOPPED",
      cls: state.lastBoot.success ? "green" : "red",
      reason: state.lastBoot.reason || "—",
    };
  }
  return { text: "NOT RUN", cls: "neutral", reason: "No boot attempt recorded." };
}

function renderOverview() {
  const s = state.status || {};
  $("stat-devices").textContent = s.total_devices ?? "—";
  $("stat-trusted").textContent = s.trusted_devices ?? "—";
  $("stat-untrusted").textContent = s.untrusted_devices ?? "—";
  const failed = [...state.events].reverse().find((event) => !event.success);
  $("stat-latest").textContent = failed ? failed.reason : "No alerts recorded.";
  $("top-device").textContent = s.device_id || "—";

  const trust = s.trust_status || "UNKNOWN";
  setStatus($("trust-badge"), trust,
    trust === "TRUSTED" ? "green" : trust === "UNTRUSTED" ? "red" : "neutral");

  // Component statuses derived only from backend data.
  const identity = state.identity || {};
  const stageValues = ["bootloader", "kernel", "filesystem"].map((name) => state.stages[name]?.trusted);
  const lastUpdate = state.ota?.last_update;
  const hasLastUpdate = lastUpdate && typeof lastUpdate === "object" && Object.keys(lastUpdate).length > 0;
  const selected = state.packages[state.packages.length - 1];
  const authEvents = state.authHistory || [];
  const lastAuthEvent = authEvents.length ? authEvents[authEvents.length - 1] : null;
  const components = [
    { label: "PUF / Identity", text: identity.puf_verified && identity.credential_derived ? "VERIFIED" : identity.registered ? "INCOMPLETE" : "NO DEVICE", cls: identity.puf_verified && identity.credential_derived ? "green" : "amber" },
    { label: "Trusted Boot", text: stageValues.some((v) => v === false) ? "FAILED" : stageValues.every((v) => v === true) ? "VERIFIED" : "NOT CHECKED", cls: stageValues.some((v) => v === false) ? "red" : stageValues.every((v) => v === true) ? "green" : "neutral" },
    { label: "OTA Updates", text: hasLastUpdate ? (lastUpdate.success ? "INSTALLED" : lastUpdate.rolled_back ? "ROLLED BACK" : "REJECTED") : selected ? (selected.signature_trusted ? "SIGNATURE VALID" : "SIGNATURE FAILED") : "NO UPDATE", cls: hasLastUpdate && lastUpdate.success ? "green" : hasLastUpdate ? "red" : selected && selected.signature_trusted ? "green" : "neutral" },
    { label: "Authentication", text: lastAuthEvent ? (lastAuthEvent.success ? "AUTHENTICATED" : "REJECTED") : "NO ATTEMPTS", cls: lastAuthEvent ? (lastAuthEvent.success ? "green" : "red") : "neutral" },
  ];
  $("component-grid").innerHTML = components.map((c) => `
    <div class="component-card"><span>${escapeHtml(c.label)}</span><strong class="status-pill ${c.cls}">${escapeHtml(c.text)}</strong></div>`).join("");

  const recent = state.events.slice(-8).reverse();
  $("timeline").innerHTML = recent.length
    ? recent.map((event) => `
      <div class="timeline-item ${event.success ? "" : "fail"}">
        <time>${escapeHtml(formatDateTime(event.timestamp))}</time>
        <strong>${escapeHtml(event.reason)} · ${escapeHtml(event.category)}</strong>
        <p>${escapeHtml(shorten(event.detail, 120))}</p>
      </div>`).join("")
    : '<p class="empty">No security events recorded.</p>';

  const alerts = [...state.events].reverse().filter((event) => !event.success).slice(0, 4);
  $("overview-alerts").innerHTML = alerts.length
    ? alerts.map((event) => `<div class="history-item"><time>${escapeHtml(formatTime(event.timestamp))}</time><span><strong>${escapeHtml(event.reason)}</strong> — ${escapeHtml(shorten(event.detail, 90))}</span></div>`).join("")
    : '<p class="empty">No alerts recorded.</p>';

  const counts = {};
  state.events.forEach((event) => { counts[event.category] = (counts[event.category] || 0) + 1; });
  const chart = $("event-chart");
  const legend = $("event-legend");
  const categories = Object.keys(counts);
  if (!categories.length) {
    chart.style.background = "var(--surface-2)";
    $("event-total").textContent = "0";
    legend.innerHTML = '<p class="empty">No data</p>';
  } else {
    let acc = 0;
    const segments = categories.map((category) => {
      const pct = (counts[category] / state.events.length) * 100;
      const segment = `${EVENT_COLORS[category] || "#64748b"} ${acc}% ${acc + pct}%`;
      acc += pct;
      return segment;
    });
    chart.style.background = `conic-gradient(${segments.join(",")})`;
    $("event-total").textContent = String(state.events.length);
    legend.innerHTML = categories.map((category) => `
      <div><i style="background:${EVENT_COLORS[category] || "#64748b"}"></i><span>${escapeHtml(category)}</span><strong>${counts[category]}</strong></div>`).join("");
  }

  const ota = state.ota || {};
  $("overview-ota-slot").textContent = ota.active_slot || "—";
  $("overview-ota-version").textContent = ota.installed_version || "—";
  $("overview-ota-signature").textContent = selected ? selected.signature_status : "—";
  $("overview-ota-rollback").textContent = ota.last_rollback ? "Yes" : "No";

  $("overview-auth-device").textContent = s.device_id || "—";
  $("overview-auth-result").textContent = lastAuthEvent ? (lastAuthEvent.success ? "ACCEPTED" : "REJECTED") : "—";
  $("overview-auth-count").textContent = String(authEvents.length);
  renderBars($("auth-chart"), authBarData(authEvents));
}

function renderIdentity() {
  const identity = state.identity || {};
  $("identity-device").textContent = identity.device_id || "—";
  const puf = badge(identity.puf_verified, "—");
  const cred = badge(identity.credential_derived, "—");
  const reg = badge(identity.registered, "—");
  setStatus($("identity-puf"), puf.text, puf.cls);
  setStatus($("identity-credential"), cred.text, cred.cls);
  setStatus($("identity-registered"), reg.text, reg.cls);
  $("identity-fingerprint").textContent = identity.credential_fingerprint || "—";
  $("identity-created").textContent = identity.created_at || "—";
}

function renderStages() {
  const stages = state.stages || {};
  ["bootloader", "kernel", "filesystem"].forEach((stage) => {
    const data = stages[stage] || {};
    const stateValue = badge(data.trusted, "NOT CHECKED");
    document.querySelectorAll(`[data-stage="${stage}"]`).forEach((node) => {
      setStatus(node.querySelector('[data-role="status"]'), stateValue.text, stateValue.cls);
      const detail = node.querySelector('[data-role="detail"]');
      if (detail) detail.textContent = data.detail || "Not checked yet.";
      const digest = node.querySelector('[data-role="digest"]');
      if (digest) digest.textContent = data.digest || "—";
      node.classList.remove("green", "red");
      if (data.trusted === true) node.classList.add("green");
      if (data.trusted === false) node.classList.add("red");
    });
  });
  $("bootloader-reason").textContent = stages.bootloader?.reason || "—";
  $("kernel-reason").textContent = stages.kernel?.reason || "—";
  $("fs-reason").textContent = stages.filesystem?.reason || "—";
  $("fs-checked").textContent = stages.filesystem?.detail || "—";
  if (stages.bootloader?.digest) $("bootloader-digest").textContent = stages.bootloader.digest;
  if (stages.kernel?.digest) $("kernel-digest").textContent = stages.kernel.digest;

  const decision = derivedBootDecision();
  setStatus($("boot-decision"), decision.text, decision.cls);
  $("boot-reason").textContent = decision.reason;
  $("boot-stopped").textContent = decision.reason && decision.text === "BOOT_STOPPED" ? decision.reason : "—";
}

function renderPackages() {
  const select = $("package-select");
  const previous = select.value;
  select.innerHTML = "";
  if (!state.packages.length) {
    const option = document.createElement("option");
    option.value = "";
    option.textContent = "No packages generated";
    select.appendChild(option);
    return;
  }
  state.packages.forEach((pkg) => {
    const option = document.createElement("option");
    option.value = pkg.package_id;
    option.textContent = `${pkg.package_id} (v${pkg.version})`;
    select.appendChild(option);
  });
  if (previous && state.packages.some((pkg) => pkg.package_id === previous)) select.value = previous;
}

function selectedPackage() {
  return state.packages.find((pkg) => pkg.package_id === $("package-select").value) || null;
}

function renderOta() {
  const ota = state.ota || {};
  const slots = ota.slots || {};
  $("ota-slot").textContent = ota.active_slot || "—";
  $("ota-version").textContent = ota.installed_version || "—";
  $("ota-available").textContent = state.packages.length ? (state.packages[state.packages.length - 1].version || "—") : "—";

  const selected = selectedPackage() || state.packages[state.packages.length - 1];
  if (selected) setStatus($("ota-signature"), selected.signature_status || "—", selected.signature_trusted ? "green" : "red");
  else $("ota-signature").textContent = "—";

  // Root-cause fix for "Rejected: undefined": an empty {} object is truthy in JS.
  const last = ota.last_update;
  const hasLastUpdate = last && typeof last === "object" && Object.keys(last).length > 0;
  $("ota-install").textContent = hasLastUpdate
    ? `${last.success ? "Success" : "Rejected"}: ${last.reason || "—"}`
    : "No installation yet";
  $("ota-rollback").textContent = ota.last_rollback ? "Rollback recorded" : "No rollback";

  ["A", "B"].forEach((name) => {
    const slot = slots[name] || {};
    const card = $(`slot-${name.toLowerCase()}`);
    if (!card) return;
    card.classList.toggle("active", ota.active_slot === name);
    card.querySelector("span").textContent = slot.status || "—";
    card.querySelector("small").textContent = slot.version ? `v${slot.version}` : "no version";
  });

  const history = ota.history || [];
  const installed = history.some((entry) => entry.action === "INSTALLED" || entry.action === "ACTIVATED");
  const stepState = {
    "ota-step-package": state.packages.length ? "done" : "",
    "ota-step-verify": selected ? (selected.signature_trusted ? "done" : "failed") : "",
    "ota-step-install": installed ? "done" : "",
    "ota-step-health": hasLastUpdate && last.success ? "done" : hasLastUpdate && last.reason === "HEALTH_CHECK_FAILED" ? "failed" : "",
    "ota-step-activate": hasLastUpdate && last.success ? "done" : hasLastUpdate && last.rolled_back ? "failed" : "",
  };
  Object.entries(stepState).forEach(([id, cls]) => {
    const step = $(id);
    if (!step) return;
    step.classList.remove("done", "failed");
    if (cls) step.classList.add(cls);
  });

  $("ota-history").innerHTML = history.length
    ? history.slice().reverse().map((entry) => `
      <div class="history-item"><time>${escapeHtml(formatDateTime(entry.timestamp))}</time>
      <span><strong>${escapeHtml(entry.action)}</strong> · ${escapeHtml(entry.package_id)} v${escapeHtml(entry.version)} — ${escapeHtml(entry.detail)}</span></div>`).join("")
    : '<p class="empty">No update events recorded.</p>';

  const counts = {};
  history.forEach((entry) => { counts[entry.action] = (counts[entry.action] || 0) + 1; });
  const colors = { INSTALLED: "#3b82f6", ACTIVATED: "#22c55e", ROLLED_BACK: "#ef4444", REJECTED: "#ef4444", DOWNGRADE_REJECTED: "#f59e0b" };
  renderBars($("ota-chart"), Object.entries(counts).map(([label, value]) => ({ label, value, color: colors[label] || "#8b5cf6" })));
}

function authBarData(events) {
  if (!events.length) return [];
  const accepted = events.filter((event) => event.success).length;
  return [
    { label: "Accepted", value: accepted, color: "#22c55e" },
    { label: "Rejected", value: events.length - accepted, color: "#ef4444" },
  ];
}

function renderBars(element, items) {
  if (!element) return;
  if (!items.length) { element.innerHTML = '<p class="empty">No data available.</p>'; return; }
  const total = items.reduce((sum, item) => sum + item.value, 0) || 1;
  element.innerHTML = items.map((item) => `
    <div class="bar-row"><span>${escapeHtml(item.label)}</span>
    <div class="bar-track"><div class="bar-fill" style="width:${(item.value / total) * 100}%;background:${item.color}"></div></div>
    <strong>${item.value}</strong></div>`).join("");
}

function renderAuth() {
  const events = state.authHistory || [];
  const lastEvent = events.length ? events[events.length - 1] : null;
  const success = state.lastAuth ? state.lastAuth.success : lastEvent ? lastEvent.success : undefined;
  const reason = state.lastAuth ? state.lastAuth.reason : lastEvent ? lastEvent.reason : "—";
  const device = state.status.device_id || "—";

  $("auth-device").textContent = device;
  setStatus($("auth-status"), success === undefined ? "—" : "REQUEST PROCESSED", success === true ? "green" : success === false ? "red" : "neutral");
  setStatus($("auth-result"), success === true ? "ACCEPTED" : success === false ? "REJECTED" : "—", success === true ? "green" : success === false ? "red" : "neutral");
  $("auth-reason").textContent = reason || "—";
  const replayCount = events.filter((event) => event.reason === "CHALLENGE_REPLAYED").length;
  $("auth-replay").textContent = replayCount ? `${replayCount} replay rejection(s) recorded` : "Single-use nonce enforced";

  $("auth-history").innerHTML = events.length
    ? events.slice().reverse().map((event) => `
      <div class="history-item"><time>${escapeHtml(formatDateTime(event.timestamp))}</time>
      <span><strong>${escapeHtml(event.device_id || "unknown")}</strong> — ${escapeHtml(event.success ? "ACCEPTED" : "REJECTED")} (${escapeHtml(event.reason)})</span></div>`).join("")
    : '<p class="empty">No authentication attempts recorded.</p>';
  renderBars($("auth-chart-page"), authBarData(events));
}

function renderEvents() {
  const select = $("event-category");
  const categories = [...new Set(state.events.map((event) => event.category))].sort();
  const current = select.value;
  select.innerHTML = '<option value="">All mechanisms</option>' +
    categories.map((category) => `<option value="${escapeHtml(category)}">${escapeHtml(category)}</option>`).join("");
  if (categories.includes(current)) select.value = current;

  const { search, category, result } = state.eventFilters;
  const filtered = state.events.filter((event) => {
    if (category && event.category !== category) return false;
    if (result === "pass" && !event.success) return false;
    if (result === "fail" && event.success) return false;
    if (search) {
      const haystack = `${event.reason} ${event.detail} ${event.device_id} ${event.action}`.toLowerCase();
      if (!haystack.includes(search.toLowerCase())) return false;
    }
    return true;
  });
  $("event-count").textContent = `${filtered.length} of ${state.events.length} events`;
  if (!filtered.length) {
    $("events-body").innerHTML = '<tr><td colspan="6" class="empty">No events match the current filters.</td></tr>';
    return;
  }
  $("events-body").innerHTML = filtered.slice().reverse().map((event) => `
    <tr>
      <td class="mono">${escapeHtml(formatDateTime(event.timestamp))}</td>
      <td>${escapeHtml(event.action)}</td>
      <td>${escapeHtml(event.category)}</td>
      <td class="mono">${escapeHtml(event.device_id || "—")}</td>
      <td><span class="severity ${event.success ? "info" : "alert"}">${event.success ? "INFO" : "ALERT"}</span></td>
      <td title="${escapeHtml(event.detail)}">${escapeHtml(event.reason)}</td>
    </tr>`).join("");
}

function renderAll() {
  renderOverview();
  renderIdentity();
  renderStages();
  renderPackages();
  renderOta();
  renderAuth();
  renderEvents();
}

async function refreshAll() {
  clearError();
  try {
    const [status, identity, stages, ota, packages, events, authHistory] = await Promise.all([
      api("/api/status"),
      api("/api/devices/identity"),
      api("/api/boot/status"),
      api("/api/ota/status"),
      api("/api/ota/packages"),
      api("/api/events?limit=500"),
      api("/api/auth/history"),
    ]);
    state.status = status;
    state.identity = identity;
    state.stages = stages;
    state.ota = ota;
    state.packages = packages;
    state.events = events;
    state.authHistory = authHistory;
    renderAll();
  } catch (error) {
    showError(error.message);
  }
}

async function withBusy(id, work) {
  const button = $(id);
  if (!button) return;
  if (!button.dataset.label) button.dataset.label = button.textContent;
  button.disabled = true;
  button.textContent = "Working…";
  try { await work(); }
  finally { button.disabled = false; button.textContent = button.dataset.label; }
}

async function runAction(id, endpoint, body, handler, confirmMessage = null) {
  if (confirmMessage && !(await confirmAction(confirmMessage))) return;
  await withBusy(id, async () => {
    clearError();
    try {
      const result = await api(endpoint, { method: "POST", body: body || {} });
      if (handler) handler(result);
      notify("Operation completed successfully", "success");
      await refreshAll();
    } catch (error) {
      showError(error.message);
      await refreshAll().catch(() => {});
    }
  });
  if (id === "reset-btn") $("test-result").textContent = "Simulation reset completed.";
}

function wire(id, endpoint, handler, body = {}, confirmMessage = null) {
  const button = $(id);
  if (button) button.addEventListener("click", () => runAction(id, endpoint, body, handler, confirmMessage));
}

function wireGet(id, endpoint, handler) {
  const button = $(id);
  if (!button) return;
  button.addEventListener("click", async () => {
    await withBusy(id, async () => {
      clearError();
      try {
        const result = await api(endpoint);
        if (handler) handler(result);
        notify("Verification completed", "success");
        await refreshAll();
      } catch (error) {
        showError(error.message);
        await refreshAll().catch(() => {});
      }
    });
  });
}

function wireTest(id, endpoint, label) {
  const button = $(id);
  if (!button) return;
  button.addEventListener("click", async () => {
    if (!(await confirmAction(`Run controlled test: ${label}? This modifies simulation artefacts.`))) return;
    await withBusy(id, async () => {
      clearError();
      try {
        const result = await api(endpoint, { method: "POST", body: {} });
        $("test-result").textContent = `${label}: ${JSON.stringify(result)}`;
        notify(`${label} completed`, "success");
        await refreshAll();
      } catch (error) {
        showError(error.message);
        $("test-result").textContent = `${label} failed: ${error.message}`;
      }
    });
  });
}

function initialize() {
  document.addEventListener("click", (event) => {
    const trigger = event.target.closest("[data-page]");
    if (trigger) setPage(trigger.dataset.page);
  });
  $("sidebar-toggle").addEventListener("click", () => $("app-shell").classList.toggle("sidebar-collapsed"));
  $("mobile-nav-toggle").addEventListener("click", () => $("app-shell").classList.toggle("mobile-open"));
  window.addEventListener("hashchange", () => {
    const page = window.location.hash.replace("#", "");
    if (PAGE_LABELS[page]) setPage(page, false);
  });

  wire("reset-btn", "/api/test/reset", () => { state.lastBoot = null; state.lastAuth = null; }, {}, "Reset the simulation to a clean baseline? This restores controlled artefacts.");
  wire("identity-register", "/api/devices/register", () => notify("Device registered", "success"));
  $("global-refresh").addEventListener("click", async () => {
    await withBusy("global-refresh", async () => { clearError(); await refreshAll(); });
  });
  wire("boot-btn", "/api/boot/run", (result) => { state.lastBoot = result; });
  wire("auth-btn", "/api/auth/request", (result) => { state.lastAuth = result; });
  wire("create-package", "/api/ota/packages", null);

  wireGet("verify-bootloader", "/api/boot/bootloader");
  wireGet("verify-kernel", "/api/boot/kernel");
  wireGet("verify-filesystem", "/api/boot/filesystem");
  wireGet("identity-refresh", "/api/devices/identity");
  wireGet("events-refresh", "/api/events?limit=500");

  wireTest("test-bootloader", "/api/test/bootloader-tamper", "Bootloader tampering");
  wireTest("test-kernel", "/api/test/kernel-tamper", "Kernel tampering");
  wireTest("test-filesystem", "/api/test/filesystem-tamper", "Filesystem tampering");
  wireTest("test-invalid-update", "/api/test/invalid-update", "Invalid update");
  wireTest("test-health-failure", "/api/test/health-failure", "Health-check failure");
  wireTest("test-unregistered-auth", "/api/test/unregistered-auth", "Unregistered device authentication");

  $("verify-package").addEventListener("click", async () => {
    const packageId = $("package-select").value;
    if (!packageId) { showError("Generate or select an update package first."); return; }
    await withBusy("verify-package", async () => {
      clearError();
      try {
        const result = await api("/api/ota/verify", { method: "POST", body: { package_id: packageId } });
        setStatus($("ota-signature"), result.reason, result.trusted ? "green" : "red");
        notify(`Package verification: ${result.reason}`, "success");
        await refreshAll();
      } catch (error) { showError(error.message); }
    });
  });

  $("install-package").addEventListener("click", async () => {
    const packageId = $("package-select").value;
    if (!packageId) { showError("Generate or select an update package first."); return; }
    if (!(await confirmAction(`Install ${packageId} into the inactive slot?`))) return;
    await withBusy("install-package", async () => {
      clearError();
      try {
        const result = await api("/api/ota/install", { method: "POST", body: { package_id: packageId } });
        $("ota-install").textContent = `${result.success ? "Success" : "Rejected"}: ${result.reason || "—"}`;
        notify(`Installation: ${result.reason}`, result.success ? "success" : "error");
        await refreshAll();
      } catch (error) { showError(error.message); }
    });
  });

  $("package-select").addEventListener("change", () => renderOta());

  $("event-search").addEventListener("input", (event) => { state.eventFilters.search = event.target.value; renderEvents(); });
  $("event-category").addEventListener("change", (event) => { state.eventFilters.category = event.target.value; renderEvents(); });
  $("event-result").addEventListener("change", (event) => { state.eventFilters.result = event.target.value; renderEvents(); });

  const initialPage = window.location.hash.replace("#", "");
  if (PAGE_LABELS[initialPage]) setPage(initialPage, false);
  refreshAll();
}

document.addEventListener("DOMContentLoaded", initialize);

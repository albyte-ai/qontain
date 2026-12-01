"use strict";

const REFRESH_MS = 3000;
const NEAR_LIMIT = 0.8;
let selectedRun = null;

// Every value from the API is rendered with textContent, never as HTML.
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") node.className = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function replace(id, nodes) {
  document.getElementById(id).replaceChildren(...nodes);
}

function emptyRow(columns, text) {
  return el("tr", {}, el("td", { class: "empty", colspan: String(columns) }, text));
}

const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
const whole = new Intl.NumberFormat();
const usd = (v) => `$${v.toFixed(v < 1 ? 4 : 2)}`;

function status(kind, label) {
  return el("span", { class: `status ${kind}` }, label);
}

function kpi(label, value, sub) {
  return el("div", { class: "kpi" },
    el("div", { class: "label" }, label),
    el("div", { class: "value" }, value),
    el("div", { class: "sub" }, sub));
}

function renderKpis(s) {
  const running = s.agents.filter((a) => a.running).length;
  const cost = s.usage.reduce((sum, u) => sum + u.cost_usd, 0);
  const tokens = s.usage.reduce((sum, u) => sum + u.prompt_tokens + u.completion_tokens, 0);
  const tools = s.usage.reduce((sum, u) => sum + u.tool_calls, 0);
  const live = s.runs.filter((r) => r.running);
  const tripped = live.filter((r) => r.breaker_tripped === true).length;
  replace("kpis", [
    kpi("Agents running", whole.format(running), `of ${whole.format(s.agents.length)} registered`),
    kpi("Spend", usd(cost), "current runs, all agents"),
    kpi("Tokens", compact.format(tokens), `${whole.format(tokens)} prompt + completion`),
    kpi("Tool calls", whole.format(tools), "brokered, all agents"),
    kpi("Breakers tripped", whole.format(tripped), `of ${whole.format(live.length)} running compose runs`),
  ]);
}

function renderAgents(agents) {
  const rows = agents.map((a) => el("tr", {},
    el("td", {}, a.name),
    el("td", {}, a.running ? status("good", "Running") : status("", "Stopped")),
    el("td", {}, a.isolation),
    el("td", {}, el("code", {}, a.image)),
    el("td", {}, a.ports.map(([h, c]) => `${h}:${c}`).join(", ") || "none"),
    el("td", {}, a.started_at)));
  replace("agents", rows.length ? rows : [emptyRow(6, "No agents registered on this host.")]);
}

function meter(label, used, limit, format) {
  const ratio = limit > 0 ? used / limit : 0;
  const level = ratio >= 1 ? "critical" : ratio >= NEAR_LIMIT ? "warning" : "";
  const state = level === "critical" ? "Exhausted" : level === "warning" ? "Near limit" : "";
  const percent = Math.round(Math.min(ratio, 1) * 100);
  const track = el("div", {
    class: "track",
    role: "meter",
    "aria-valuemin": "0",
    "aria-valuemax": String(limit),
    "aria-valuenow": String(used),
    "aria-label": label,
    title: `${format(used)} of ${format(limit)}`,
  }, el("div", { class: "fill" }));
  track.firstChild.style.width = `${percent}%`;
  return el("div", { class: `meter ${level}` },
    el("div", { class: "row" },
      el("span", {}, label),
      el("span", {}, state ? el("span", { class: "state" }, `${state} · `) : "",
        `${format(used)} / ${format(limit)} (${Math.round(ratio * 100)}%)`)),
    track);
}

function renderBudgets(usage) {
  const cards = usage.map((u) => {
    const tokens = u.prompt_tokens + u.completion_tokens;
    const b = u.budget || {};
    const meters = [];
    if (b.max_tokens) meters.push(meter("Tokens", tokens, b.max_tokens, (v) => whole.format(v)));
    if (b.max_cost_usd) meters.push(meter("Cost", u.cost_usd, b.max_cost_usd, usd));
    if (b.max_tool_calls) meters.push(meter("Tool calls", u.tool_calls, b.max_tool_calls, (v) => whole.format(v)));
    return el("div", { class: "agent-usage" },
      el("h3", {}, u.agent),
      el("p", { class: "figures" },
        `${whole.format(tokens)} tokens · ${usd(u.cost_usd)} · ${whole.format(u.requests)} requests · ${whole.format(u.tool_calls)} tool calls`),
      ...(meters.length ? meters : [el("p", { class: "muted" }, "No budget limits set.")]));
  });
  replace("budgets", cards.length ? cards : [el("p", { class: "muted" }, "No usage recorded yet.")]);
}

function breaker(run) {
  if (run.breaker_tripped === true) return status("critical", "Tripped: egress denied");
  if (run.breaker_tripped === false) return status("good", "Closed");
  return status("", run.running ? "Unknown (broker did not answer)" : "Not running");
}

function renderRuns(runs) {
  const rows = runs.map((r) => el("tr", {},
    el("td", {}, el("code", {}, r.compose_file)),
    el("td", {}, r.running ? status("good", `Running (pid ${r.pid})`) : status("", "Stopped")),
    el("td", {}, r.broker_port ?? "none"),
    el("td", {}, breaker(r))));
  replace("runs", rows.length ? rows : [emptyRow(4, "No detached compose runs.")]);
}

function renderRecordings(recordings) {
  const select = document.getElementById("recording");
  if (selectedRun === null || !recordings.includes(selectedRun)) selectedRun = recordings[0] ?? null;
  const current = [...select.options].map((o) => o.value);
  if (current.join() !== recordings.join()) {
    select.replaceChildren(...recordings.map((r) => el("option", { value: r }, r)));
  }
  if (selectedRun) select.value = selectedRun;
}

function eventDetail(e) {
  const d = e.detail || {};
  const parts = [];
  if (d.host) parts.push(d.host);
  if (d.tool) parts.push(`tool ${d.tool}`);
  if (d.channel) parts.push(`channel ${d.channel}${d.to_agent ? ` → ${d.to_agent}` : ""}`);
  if (d.status !== undefined) parts.push(`HTTP ${d.status}`);
  if (d.outcome) parts.push(d.outcome);
  if (d.reason) parts.push(d.reason);
  if (d.differed) parts.push(`differs: ${d.differed}`);
  if (d.max_bytes !== undefined) parts.push(`byte cap ${d.max_bytes} reached, bodies dropped`);
  if (d.prompt_tokens !== undefined) parts.push(`${d.prompt_tokens}+${d.completion_tokens ?? 0} tokens`);
  if (d.cost_usd) parts.push(usd(d.cost_usd));
  return parts.join(" · ") || "—";
}

// Kinds and outcomes the broker records (state::events::{EventKind, Outcome}).
const REFUSED = new Set([
  "denied_unknown_source", "denied_invalid_host", "denied_not_in_allowlist", "denied_budget",
  "denied_not_allowed", "denied_no_wire", "rejected_schema", "rejected_not_json",
  "replay_diverged", "rejected_header_mismatch",
]);
const FAILED = new Set(["no_backend", "backend_failed", "delivery_failed"]);
const ABANDONED = new Set(["cancelled"]);

function kindCell(e) {
  const d = e.detail || {};
  const outcome = String(d.outcome || "");
  if (e.kind === "egress_denied" || REFUSED.has(outcome)) {
    return status("critical", e.kind === "egress_denied" ? e.kind : `${e.kind} (${outcome})`);
  }
  if (FAILED.has(outcome)) return status("critical", `${e.kind} (${outcome})`);
  if (outcome === "allowed_over_budget") return status("warning", `${e.kind} (over budget)`);
  if (ABANDONED.has(outcome)) return status("warning", `${e.kind} (${outcome})`);
  if (e.kind === "recorder_truncated") return status("warning", e.kind);
  if (d.metering === "failed") return status("warning", `${e.kind} (unmetered)`);
  return status("", e.kind);
}

async function renderEvents() {
  const run = selectedRun;
  if (!run) {
    replace("events", [emptyRow(5, "No recorded runs yet.")]);
    return;
  }
  const response = await fetch(`/api/runs/${encodeURIComponent(run)}/events`);
  const events = response.ok ? await response.json() : [];
  // Another run was picked while this one loaded: its events are on the way.
  if (run !== selectedRun) return;
  const rows = events.slice().reverse().map((e) => el("tr", {},
    el("td", { class: "num" }, e.seq),
    el("td", {}, new Date(e.ts_ms).toLocaleTimeString()),
    el("td", {}, kindCell(e)),
    el("td", {}, e.agent),
    el("td", {}, eventDetail(e))));
  replace("events", rows.length ? rows : [emptyRow(5, "This run has no events.")]);
}

async function refresh() {
  try {
    const response = await fetch("/api/snapshot");
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const s = await response.json();
    renderKpis(s);
    renderAgents(s.agents);
    renderBudgets(s.usage);
    renderRuns(s.runs);
    renderRecordings(s.recordings);
    await renderEvents();
    document.getElementById("updated").textContent = `Updated ${new Date(s.generated_at_ms).toLocaleTimeString()}`;
  } catch (e) {
    document.getElementById("updated").textContent = `Could not refresh: ${e.message}`;
  } finally {
    // The next refresh starts once this one is done, so slow ones never pile up.
    setTimeout(refresh, REFRESH_MS);
  }
}

document.getElementById("recording").addEventListener("change", (event) => {
  selectedRun = event.target.value;
  renderEvents();
});
refresh();

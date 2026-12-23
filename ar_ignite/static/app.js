"use strict";
// Log text can be written by an attacker, so it only ever reaches the page as text, never as HTML.

const LEVELS = ["critical", "high", "medium", "low"];
const STATUSES = ["new", "investigating", "closed"];
const TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
  "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement",
  "Collection", "Command and Control", "Exfiltration", "Impact"];
const POLL_MS = 3000;

const $ = (id) => document.getElementById(id);
const label = (word) => word[0].toUpperCase() + word.slice(1);
let state = null, lastJson = "", selected = null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "onclick") node.onclick = value;
    else node.setAttribute(key, value);
  }
  node.append(...children);
  return node;
}

function svg(tag, attrs, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

const levelTag = (level) => el("span", { class: "level" }, el("span", { class: `dot ${level}` }), label(level));

function when(ts, withDate = true) {
  const options = { hour: "2-digit", minute: "2-digit" };
  if (withDate) Object.assign(options, { day: "numeric", month: "short" });
  return new Date(ts * 1000).toLocaleString([], options);
}

function visibleAlerts() {
  return state.alerts.filter((a) =>
    (!$("level").value || a.level === $("level").value) && (!$("status").value || a.status === $("status").value));
}

function renderTiles(alerts) {
  const open = alerts.filter((a) => a.status !== "closed");
  const tiles = [
    ["Open alerts", open.length],
    ["Critical, open", open.filter((a) => a.level === "critical").length],
    ["High, open", open.filter((a) => a.level === "high").length],
    ["Alerts in range", alerts.length],
    ["Events collected", state.events],
  ];
  $("tiles").replaceChildren(...tiles.map(([name, value]) =>
    el("div", { class: "tile" }, name, el("strong", {}, value.toLocaleString()))));
}

function renderChart(alerts) {
  const { start, end, step } = state;
  const buckets = Array.from({ length: (end - start) / step }, (_, i) => ({ start: start + i * step, total: 0 }));
  for (const alert of alerts) {
    const bucket = buckets[Math.floor((alert.last_ts - start) / step)];
    if (!bucket) continue;
    bucket[alert.level] = (bucket[alert.level] || 0) + 1;
    bucket.total++;
  }
  $("legend").replaceChildren(...LEVELS.map(levelTag));

  const width = Math.max($("chart").clientWidth, 300), height = 180, left = 28, bottom = 24, top = 8;
  const tick = Math.max(1, Math.ceil(Math.max(...buckets.map((b) => b.total)) / 4));
  const y = (value) => height - bottom - value * (height - bottom - top) / (tick * 4);
  const band = (width - left) / buckets.length, bar = Math.min(24, band - 2);
  const root = svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "group", "aria-label": "Alerts over time by severity" });

  for (let i = 0; i <= 4; i++) {
    root.append(svg("line", { x1: left, x2: width, y1: y(i * tick), y2: y(i * tick), class: i ? "grid" : "axis" }),
      svg("text", { x: left - 8, y: y(i * tick) + 4, "text-anchor": "end" }, String(i * tick)));
  }
  const every = Math.ceil(buckets.length / Math.min(8, Math.floor(width / 90)));
  buckets.forEach((bucket, i) => {
    const x = left + i * band + (band - bar) / 2;
    let base = 0;
    const present = LEVELS.filter((level) => bucket[level]).reverse();
    present.forEach((level, n) => {
      const y0 = y(base) - (n ? 2 : 0), y1 = y(base += bucket[level]);
      const r = n === present.length - 1 ? Math.min(4, bar / 2, y0 - y1) : 0;
      root.append(svg("path", { class: level,
        d: `M${x},${y0}V${y1 + r}Q${x},${y1} ${x + r},${y1}H${x + bar - r}Q${x + bar},${y1} ${x + bar},${y1 + r}V${y0}Z` }));
    });
    const name = step < 86400 ? when(bucket.start, step > 3600) : new Date(bucket.start * 1000).toLocaleDateString([], { day: "numeric", month: "short" });
    if (i % every === 0) root.append(svg("text", { x: left + i * band, y: height - 6 }, name));
    const counts = LEVELS.filter((level) => bucket[level]).map((level) => `${bucket[level]} ${level}`);
    const hit = svg("rect", { class: "hit", x: left + i * band, y: top, width: band, height: height - bottom - top });
    if (bucket.total) {
      hit.setAttribute("tabindex", "0");
      hit.setAttribute("role", "img");
      hit.setAttribute("aria-label", `${name}: ${counts.join(", ")}`);
      hit.onpointermove = hit.onfocus = () => showTooltip(hit, bucket, name);
      hit.onpointerleave = hit.onblur = () => { $("tooltip").hidden = true; };
    }
    root.append(hit);
  });
  $("tooltip").hidden = true;
  $("chart").replaceChildren(root);
}

function showTooltip(target, bucket, name) {
  const tip = $("tooltip"), box = target.getBoundingClientRect();
  tip.replaceChildren(el("div", { class: "muted" }, name), ...LEVELS.filter((level) => bucket[level]).map((level) =>
    el("div", { class: "level" }, el("span", { class: `dot ${level}` }), el("strong", {}, String(bucket[level])), label(level))));
  tip.querySelectorAll(".level").forEach((row) => { row.style.display = "flex"; });
  tip.hidden = false;
  tip.style.left = `${Math.min(box.right + 8, innerWidth - tip.offsetWidth - 8)}px`;
  tip.style.top = `${box.top}px`;
}

function renderAlerts(alerts) {
  const focused = document.activeElement?.dataset?.alert;
  const list = $("alerts"), scroll = list.scrollTop;
  list.replaceChildren(...alerts.map((a) => el("button", {
    class: "row", "data-alert": a.id, "aria-pressed": String(a.id === selected),
    onclick: () => { selected = a.id; render(); },
  }, levelTag(a.level), el("span", {}, a.title), el("span", { class: "time" }, when(a.last_ts)),
  el("span", { class: "sub" }, a.count > 1 ? `${label(a.status)}, seen ${a.count} times` : label(a.status)))));
  if (!alerts.length) {
    list.append(el("p", { class: "muted" }, state.alerts.length ? "No alerts match these filters." : "No alerts in this time range."));
  }
  if (state.truncated) list.append(el("p", { class: "muted" }, "Only the newest 500 alerts are shown."));
  list.scrollTop = scroll;
  if (focused) list.querySelector(`[data-alert="${focused}"]`)?.focus({ preventScroll: true });
}

function renderDetail(alerts) {
  const box = $("detail"), alert = alerts.find((a) => a.id === selected);
  if (!alert) return box.replaceChildren(el("h2", {}, "Alert details"), el("p", { class: "muted" }, "Nothing to show."));
  const focused = box.contains(document.activeElement) && document.activeElement.dataset.status;
  const rule = state.rules.find((r) => r.id === alert.rule_id);
  const text = (title, body) => [el("h3", {}, title), el("p", { class: "detail-text" }, body)];
  const evidence = { Time: new Date(alert.event.ts * 1000).toLocaleString(), Log: alert.event.channel,
    "Event ID": alert.event.event_id, Computer: alert.event.computer, ...alert.event.data };
  box.replaceChildren(
    el("h2", {}, alert.title), levelTag(alert.level),
    el("div", { class: "actions", role: "group", "aria-label": "Alert status" }, ...STATUSES.map((status) => el("button", {
      "aria-pressed": String(alert.status === status), "data-status": status, onclick: () => setStatus(alert, status),
    }, label(status)))),
    ...text("What happened", alert.explain.what), ...text("Why it matters", alert.explain.why),
    ...text("What to do", alert.explain.action),
    el("h3", {}, "MITRE ATT&CK"),
    el("p", {}, rule ? rule.mitre.map((t) => `${t.id} ${t.name}`).join(", ") : "This rule was removed."),
    el("h3", {}, "Evidence"),
    el("dl", {}, ...Object.entries(evidence).flatMap(([key, value]) => [el("dt", {}, key), el("dd", { tabindex: "-1" }, String(value))])));
  if (focused) box.querySelector(`[data-status="${focused}"]`)?.focus({ preventScroll: true });
}

function renderCoverage(alerts) {
  const hits = {};
  for (const alert of alerts) hits[alert.rule_id] = (hits[alert.rule_id] || 0) + 1;
  const byTactic = Object.fromEntries(TACTICS.map((t) => [t, {}]));
  for (const rule of state.rules) for (const technique of rule.mitre) for (const tactic of technique.tactics) {
    const cell = byTactic[tactic][technique.id] ||= { name: technique.name, hits: 0 };
    cell.hits += hits[rule.id] || 0;
  }
  const covered = TACTICS.filter((t) => Object.keys(byTactic[t]).length);
  const missing = TACTICS.filter((t) => !covered.includes(t));
  const techniques = new Set(state.rules.flatMap((r) => r.mitre.map((t) => t.id)));
  $("coverage").textContent = `${state.rules.length} rules cover ${techniques.size} techniques in ${covered.length} of ` +
    `${TACTICS.length} tactics. Not covered: ${missing.join(", ")}.`;
  $("matrix").replaceChildren(...covered.map((tactic) => el("div", { class: "tactic" }, el("h3", {}, tactic),
    el("ul", {}, ...Object.entries(byTactic[tactic]).map(([id, cell]) => el("li", {}, el("div", {}, cell.name),
      el("span", { class: "muted" }, id),
      ...(cell.hits ? [" ", el("span", { class: "hits" }, `${cell.hits} alert${cell.hits > 1 ? "s" : ""}`)] : [])))))));
}

function renderSources() {
  $("sources").replaceChildren(...state.sources.map((s) => el("li", {},
    el("span", { class: "level" }, el("span", { class: `dot ${s.status === "OK" ? "ok" : "off"}` })),
    el("span", {}, s.channel), el("span", { class: "muted" }, s.status === "OK" ? "Collecting" : s.status))));
}

function renderNotice() {
  const broken = state.sources.filter((s) => s.status !== "OK").length;
  $("notice").hidden = !state.demo && !broken;
  $("notice").textContent = state.demo ? "Demo mode: these events are made up."
    : `${broken} of ${state.sources.length} log sources cannot be read, so some attacks would be missed. See Log sources below.`;
}

function render() {
  if (!state) return;
  const alerts = visibleAlerts();
  if (!alerts.some((a) => a.id === selected)) selected = alerts[0]?.id;
  renderNotice();
  renderTiles(alerts);
  renderChart(alerts);
  renderAlerts(alerts);
  renderDetail(alerts);
  renderCoverage(alerts);
  renderSources();
}

function renderConnection(ok) {
  const checked = state && Math.max(0, ...state.sources.map((s) => s.checked));
  let text = "Live";
  if (!ok) text = "Disconnected. Is AR IGNITE still running?";
  else if (state.demo) text = "Demo";
  else if (Date.now() / 1000 - checked > 30) text = "The collector is not running";
  if ($("connection").textContent !== text) $("connection").textContent = text;
}

async function refresh() {
  const hours = $("hours").value;
  try {
    const reply = await fetch(`/api/state?hours=${hours}`);
    if (!reply.ok) throw new Error(reply.status);
    const next = await reply.json();
    if (hours !== $("hours").value) return;  // the range changed while this was loading
    state = next;
    // Redraw only when something changed, so reading and scrolling are not interrupted.
    const json = JSON.stringify({ ...next, sources: next.sources.map((s) => [s.channel, s.status]) });
    if (json !== lastJson) render();
    lastJson = json;
    renderConnection(true);
  } catch {
    renderConnection(false);
  }
}

async function setStatus(alert, status) {
  selected = alert.id;
  try {
    await fetch(`/api/alerts/${alert.id}/${status}`, { method: "POST", headers: { "X-AR-Ignite": "1" } });
  } catch { /* refresh reports the lost connection */ }
  refresh();
}

async function poll() {
  await refresh();
  setTimeout(poll, POLL_MS);
}

$("hours").onchange = refresh;
$("level").onchange = $("status").onchange = render;
addEventListener("resize", render);
poll();

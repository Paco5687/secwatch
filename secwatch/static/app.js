/* secwatch UI — hash-routed SPA, no build step, no dependencies.
   All URLs are relative so the app works at / or under a proxy subpath. */
"use strict";

const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const fmtN = n => n >= 1e6 ? (n/1e6).toFixed(1)+"M" : n >= 1e4 ? Math.round(n/1e3)+"k" : n >= 1000 ? (n/1e3).toFixed(1)+"k" : String(n ?? 0);
const fmtT = ts => new Date(ts*1000).toLocaleString([], {month:"short", day:"numeric", hour:"2-digit", minute:"2-digit"});
const fmtAgo = ts => {
  if (!ts) return "never";
  const s = Math.max(0, Date.now()/1000 - ts);
  if (s < 90) return Math.round(s) + "s ago";
  if (s < 5400) return Math.round(s/60) + "m ago";
  if (s < 172800) return Math.round(s/3600) + "h ago";
  return Math.round(s/86400) + "d ago";
};
const chip = sev => `<span class="chip sev-${esc(sev)}"><i></i>${esc(sev)}</span>`;
const ipLink = ip => ip && ip !== "-" ? `<a class="iplink" data-ip="${esc(ip)}">${esc(ip)}</a>` : `<span class="mono">${esc(ip)}</span>`;

let CFG = {mut: {}, auth: false, llm: false, version: ""};
let hoursSel = () => +($("hours").value || 24);

async function jget(url) { const r = await fetch(url); if (!r.ok) throw new Error(r.status); return r.json(); }
async function jpost(url, body) {
  return fetch(url, {method: "POST",
    headers: body !== undefined ? {"Content-Type": "application/json", ...CFG.mut} : {...CFG.mut},
    body: body !== undefined ? JSON.stringify(body) : undefined})
    .then(r => r.json()).catch(() => ({ok: false, message: "request failed"}));
}

/* ---------- theme ---------- */
const THEME_KEY = "secwatch-theme";
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  $("theme").value = t;
  try { localStorage.setItem(THEME_KEY, t); } catch (e) {}
}
$("theme").addEventListener("change", () => applyTheme($("theme").value));

/* ---------- router ---------- */
const VIEWS = {};   // name -> {title, render()}
let current = null, refreshTimer = null;

function parseHash() {
  const h = location.hash.replace(/^#\/?/, "");
  const [name, qs] = h.split("?");
  const params = new URLSearchParams(qs || "");
  return {name: name || "overview", params};
}
function nav(name, params) {
  const qs = params ? "?" + new URLSearchParams(params).toString() : "";
  location.hash = "#/" + name + qs;
}
async function route() {
  const {name, params} = parseHash();
  const view = VIEWS[name] || VIEWS.overview;
  current = {name: VIEWS[name] ? name : "overview", params};
  document.querySelectorAll(".navitem").forEach(el =>
    el.classList.toggle("active", el.dataset.view === current.name));
  $("viewTitle").textContent = view.title;
  $("view").innerHTML = `<div class="empty">Loading…</div>`;
  try { await view.render(params); }
  catch (e) { $("view").innerHTML = `<div class="card"><div class="empty">Failed to load: ${esc(e.message || e)}</div></div>`; }
  $("foot").textContent = `updated ${new Date().toLocaleTimeString()} · auto-refresh 30s`;
}
window.addEventListener("hashchange", route);
document.querySelectorAll(".navitem").forEach(el =>
  el.addEventListener("click", () => nav(el.dataset.view)));
$("hours").addEventListener("change", () => route());

function scheduleRefresh() {
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = setInterval(() => {
    const el = document.activeElement;
    const typing = el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA");
    if (document.hidden || typing || $("dossier").classList.contains("open")) return;
    const v = current && VIEWS[current.name];
    if (v && v.refresh) {
      v.refresh().then(() => { $("foot").textContent = `updated ${new Date().toLocaleTimeString()} · auto-refresh 30s`; })
        .catch(() => {});
    } else route();
  }, 30000);
}

/* ---------- shared chart ---------- */
function drawBars(svg, series, hours) {
  const W = svg.clientWidth || 700, H = +svg.getAttribute("height") || 180;
  const padL = 36, padR = 6, padT = 8, padB = 20;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  if (!series.length) { svg.innerHTML = `<text x="${W/2}" y="${H/2}" text-anchor="middle">no traffic data yet</text>`; return; }
  const max = Math.max(...series.map(d => d.r), 1);
  const iw = W - padL - padR, ih = H - padT - padB;
  const n = series.length, bw = Math.max(2, iw/n - 2);
  let g = "";
  for (let i = 1; i <= 3; i++) {
    const v = max * i / 3, y = padT + ih - ih * i / 3;
    g += `<line x1="${padL}" y1="${y}" x2="${W-padR}" y2="${y}" stroke="var(--grid)" stroke-width="1"/>`;
    g += `<text x="${padL-6}" y="${y+4}" text-anchor="end">${fmtN(Math.round(v))}</text>`;
  }
  const t0 = series[0].t, t1 = series[n-1].t, span = Math.max(t1 - t0, 1);
  series.forEach(d => {
    const x = padL + (n === 1 ? 0 : (d.t - t0) / span * (iw - bw));
    const h = Math.max(d.r > 0 ? 2 : 0, d.r / max * ih);
    g += `<rect class="bar" x="${x}" y="${padT+ih-h}" width="${bw}" height="${h}" rx="2"
           data-t="${d.t}" data-r="${d.r}" data-e="${d.e ?? ""}"/>`;
  });
  g += `<line x1="${padL}" y1="${padT+ih}" x2="${W-padR}" y2="${padT+ih}" stroke="var(--baseline)" stroke-width="1"/>`;
  const labelEvery = Math.ceil(n / 6);
  series.forEach((d, i) => {
    if (i % labelEvery) return;
    const x = padL + (n === 1 ? 0 : (d.t - t0) / span * (iw - bw));
    const opts = hours > 48 ? {month:"short", day:"numeric"} : {hour:"2-digit", minute:"2-digit"};
    g += `<text x="${x}" y="${H-4}">${new Date(d.t*1000).toLocaleString([], opts)}</text>`;
  });
  svg.innerHTML = g;
  const tip = $("tooltip");
  svg.querySelectorAll(".bar").forEach(b => {
    b.addEventListener("mousemove", e => {
      tip.style.display = "block";
      tip.style.left = Math.min(e.clientX + 12, window.innerWidth - 190) + "px";
      tip.style.top = (e.clientY - 44) + "px";
      tip.innerHTML = `<div class="t">${fmtT(+b.dataset.t)}</div>` +
        `<b>${(+b.dataset.r).toLocaleString()}</b> requests` +
        (b.dataset.e !== "" && +b.dataset.e ? ` · ${(+b.dataset.e).toLocaleString()} errors` : "");
    });
    b.addEventListener("mouseleave", () => tip.style.display = "none");
  });
}

/* ---------- dossier drawer (IP drill-down) ---------- */
async function openDossier(ip) {
  const d = $("dossier"), ov = $("overlay");
  d.innerHTML = `<div class="dhead"><span class="dip">${esc(ip)}</span></div><div class="empty">Loading…</div>`;
  d.classList.add("open"); ov.classList.add("open");
  let info;
  try { info = await jget(`api/ipinfo?ip=${encodeURIComponent(ip)}`); }
  catch (e) { d.innerHTML += `<div class="empty">lookup failed</div>`; return; }
  const b = info.ban;
  let banBtn = "";
  if (b) banBtn = `<button class="danger" data-act="unban">Unban</button><button data-act="unban_allow" title="unban and never ban this IP again">Unban + allowlist</button>`;
  else if (!info.trusted && !info.allowlisted) banBtn = `<button class="danger" data-act="ban">Ban 24h</button>`;
  if (info.allowlisted) banBtn += `<button data-act="unallow">Remove from allowlist</button>`;
  else if (!info.trusted && !b) banBtn += `<button data-act="allow" title="never ban this IP">Allowlist</button>`;
  const evs = (info.events || []).map(e =>
    `<div class="devent sev-${esc(e.severity)}">
       <div class="when">${fmtT(e.ts)} · ${esc(e.rule)}${e.count > 1 ? " ×" + e.count : ""}</div>
       <div class="what">${esc(e.path || e.detail || "")}</div>
     </div>`).join("");
  const fw = info.firewall || {}, geo = fw.geo || {};
  const where = [geo.city, geo.region && geo.region !== geo.city ? geo.region : "", geo.country]
    .filter(Boolean).join(", ");
  const geoLine = (where || geo.org)
    ? `<div class="drdns">${tmFlag(geo.cc)} ${esc(where || "unknown location")}` +
      `${geo.org ? ` · ${esc(geo.org)}${geo.asn ? " (AS" + geo.asn + ")" : ""}` : ""}</div>` : "";
  const fwSec = (fw.blocks_24h || fw.ids_24h)
    ? `<div class="dsec">Perimeter firewall (24h)</div>
       <div class="dstats"><span><b>${fmtN(fw.blocks_24h)}</b>blocked</span><span><b>${fmtN(fw.ids_24h)}</b>IDS alerts</span></div>` +
      ((fw.ports || []).length ? `<div class="tirow">${fw.ports.map(([p, proto, n]) =>
        `<span class="tmchip">${esc(tmPort(p, proto))} ×${fmtN(n)}</span>`).join("")}</div>` : "") +
      (fw.sigs || []).map(([s, n]) => `<div class="devent sev-medium"><div class="what">${esc(s)}${n > 1 ? " ×" + n : ""}</div></div>`).join("")
    : "";
  d.innerHTML =
    `<div class="dhead"><span class="dip">${esc(ip)}</span>` +
    (info.trusted ? `<span class="tag">trusted</span>` : "") +
    (info.allowlisted ? `<span class="tag">allowlisted</span>` : "") +
    (b ? `<span class="tag" style="background:var(--crit);color:var(--chip-ink)">banned</span>` : "") +
    `<div class="spacer" style="flex:1"></div>${info.trusted ? "" : banBtn}` +
    `<button data-act="close">✕</button></div>` +
    `<div class="drdns">${esc(info.rdns || "no reverse DNS")}` +
    (info.trusted || ip.includes("/") ? "" : ` · ${abuseLink(ip)}`) + `</div>` + geoLine +
    (b ? `<div class="drdns">why: <b>${esc(b.reason || b.rule)}</b> · source: ${esc(info.ban_source || b.banned_by)} · until ${fmtT(b.expires)}</div>` : "") +
    `<div class="dstats">
       <span><b>${fmtN(info.requests)}</b>requests ${info.hours}h</span>
       <span><b>${fmtN(info.s4xx)}</b>4xx</span>
       <span><b>${(info.events || []).length}</b>events</span>
       <span><b>${info.last_seen ? fmtAgo(info.last_seen) : "–"}</b>last seen</span>
     </div>` +
    `<div class="dsec">Traffic (24h)</div><svg id="dChart" width="100%" height="70"></svg>` + fwSec +
    `<div class="dsec">Events</div>` + (evs || `<div class="empty">No events recorded.</div>`);
  drawBars($("dChart"), info.series || [], 24);
  d.querySelectorAll("[data-act]").forEach(btn => btn.addEventListener("click", async () => {
    const act = btn.dataset.act;
    if (act === "close") return closeDossier();
    if (act === "ban") { await jpost("api/ban", {ip}); openDossier(ip); }
    if (act === "unban") { await jpost("api/unban", {ip}); openDossier(ip); }
    if (act === "unban_allow") { await jpost("api/unban", {ip, allowlist: true}); openDossier(ip); }
    if (act === "allow") { await jpost("api/allowlist", {entry: ip, action: "add"}); openDossier(ip); }
    if (act === "unallow") { await jpost("api/allowlist", {entry: ip, action: "remove"}); openDossier(ip); }
  }));
}
function closeDossier() { $("dossier").classList.remove("open"); $("overlay").classList.remove("open"); }
$("overlay").addEventListener("click", closeDossier);
document.addEventListener("keydown", e => { if (e.key === "Escape") closeDossier(); });
// any .iplink anywhere opens the dossier
document.addEventListener("click", e => {
  const t = e.target.closest && e.target.closest(".iplink");
  if (t && t.dataset.ip) { e.preventDefault(); openDossier(t.dataset.ip); }
});

/* ================= views ================= */

/* ---------- threat map (home) ---------- */
const TM_WIN_KEY = "secwatch-tmwin";
const TM_KIND = {block: ["Blocked", "k-block"], ids: ["IDS", "k-ids"], edge: ["Edge", "k-edge"]};
let TM = null, tmData = null, tmTimer = null;
let tmWin = (() => { try { return localStorage.getItem(TM_WIN_KEY) || "24h"; } catch (e) { return "24h"; } })();

const tmPlace = p => [p.city, p.region && p.region !== p.city ? p.region : "", p.country]
  .filter(Boolean).join(", ");
const tmPort = (port, proto) => `${(proto || "").toUpperCase()} ${port}` +
  (tmService(port) ? ` · ${tmService(port)}` : "");
const abuseLink = ip => `<a class="extlink" href="https://www.abuseipdb.com/check/${encodeURIComponent(ip)}" ` +
  `target="_blank" rel="noopener noreferrer">AbuseIPDB ↗</a>`;

function tmInfoHTML(p) {
  const ports = (p.ports || []).map(([port, proto, n]) =>
    `<span class="tmchip">${esc(tmPort(port, proto))} ×${fmtN(n)}</span>`).join("");
  const sigs = (p.sigs || []).map(([s, n]) => `<div class="tisig">${esc(s)}${n > 1 ? " ×" + n : ""}</div>`).join("");
  const rules = (p.rules || []).map(([r, n]) => `<span class="tmchip">${esc(r)} ×${n}</span>`).join("");
  return `<div class="tihead"><span class="mono">${esc(p.ip)}</span><button data-tmclose title="close">✕</button></div>
    <div class="tiplace">${tmFlag(p.cc)} ${esc(tmPlace(p) || "Unknown location")}${p.radius ? ` <span class="muted">(±${p.radius} km)</span>` : ""}</div>
    <div class="tiorg">${esc(p.org || "unknown provider")}${p.asn ? ` · AS${p.asn}` : ""}</div>
    <div class="tinums"><span><b class="c-block">${fmtN(p.block)}</b> blocked</span>
      <span><b class="c-ids">${fmtN(p.ids)}</b> IDS</span><span><b class="c-edge">${fmtN(p.edge)}</b> edge</span>
      <span class="muted">${fmtAgo(p.last)}</span></div>
    ${ports ? `<div class="tirow">${ports}</div>` : ""}${rules ? `<div class="tirow">${rules}</div>` : ""}${sigs}
    <div class="tilinks">${abuseLink(p.ip)}<a class="iplink" data-ip="${esc(p.ip)}">Open dossier</a></div>`;
}

function tmShowInfo(p) {
  const box = $("tmInfo");
  if (!box) return;
  if (!p) { box.hidden = true; return; }
  box.innerHTML = tmInfoHTML(p);
  box.hidden = false;
  box.querySelector("[data-tmclose]").addEventListener("click", () => {
    box.hidden = true; if (TM) TM.selected = null;
  });
}

function tmFeedStatus(fw, geo) {
  let feed;
  if (!fw.enabled) feed = `<span class="dot off"></span>Firewall feed not connected · <span class="muted">set <span class="mono">firewall_log</span> in secwatch.yaml to add pfSense blocks</span>`;
  else if (fw.error) feed = `<span class="dot err"></span>Firewall feed: ${esc(fw.error)}`;
  else {
    // last_rx is this process's; last_event survives a restart
    const last = Math.max(fw.last_rx || 0, fw.last_event || 0);
    const silence = fw.silence || {};
    const stale = !last || Date.now() / 1000 - last > 1800 || silence.alert;
    feed = `<span class="dot ${stale ? "warn" : "on"}"></span>Firewall feed udp ${esc(fw.listen)} · ` +
      (last ? `last log ${fmtAgo(last)}` : "nothing received yet") +
      (silence.alert ? ` · <span class="c-ids">no blocks for ${fmtN(Math.floor(silence.silent_secs / 60))} min` +
        ` (usually ~${esc(String(silence.rate_per_min))}/min): restart syslogd on the firewall</span>` : "") +
      (fw.rejected_sender ? ` · <span class="c-ids">${fmtN(fw.rejected_sender)} from unknown senders ignored</span>` : "") +
      (fw.dropped ? ` · <span class="c-ids">${fmtN(fw.dropped)} dropped (rate limit)</span>` : "");
  }
  let g;
  const city = geo.city || {};
  if (city.error) g = `GeoIP: <span class="c-ids">${esc(city.error)}</span>` +
    (geo.auto_update ? " · DB-IP Lite downloads automatically a minute after start" : "");
  else {
    const built = city.built ? new Date(city.built * 1000).toISOString().slice(0, 7) : "";
    g = geo.attribution === "dbip"
      ? `<a class="extlink" href="https://db-ip.com" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a> ${esc(built)}`
      : geo.attribution === "maxmind"
        ? `Includes GeoLite2 data created by MaxMind, available from <a class="extlink" href="https://www.maxmind.com" target="_blank" rel="noopener noreferrer">maxmind.com</a>`
        : `GeoIP: ${esc(city.type || "")} ${esc(built)}`;
  }
  return `<span>${feed}</span><span>${g}</span>`;
}

function tmBars(rows, label, val, sub) {
  if (!rows.length) return "";
  const max = Math.max(1, ...rows.map(val));
  return rows.map(r => `<div class="barrow"><span class="bl">${label(r)}</span>
      <span class="bt"><i style="width:${Math.max(3, val(r) / max * 100).toFixed(1)}%"></i></span>
      <span class="bn">${fmtN(val(r))}</span>${sub ? `<span class="bs">${sub(r)}</span>` : ""}</div>`).join("");
}

function tmRender(d) {
  tmData = d;
  const t = d.totals || {}, th = d.threat || {level: "low", reasons: []};
  const onMap = (d.ips || []).filter(p => p.lat != null).length;
  $("tmStats").innerHTML =
    `<div><b class="c-block">${fmtN(onMap)}</b> sources on the map</div>` +
    `<div><b class="c-block">${fmtN((t.blocks_1h || 0) + (t.ids_1h || 0) + (t.edge_1h || 0))}</b> hits · 1h</div>` +
    `<div><b class="c-block">${fmtN((t.blocks_24h || 0) + (t.ids_24h || 0) + (t.edge_24h || 0))}</b> hits · 24h</div>`;
  $("tmThreat").innerHTML = `<div class="tlabel">Inbound threat</div>` +
    `<div class="tlevel lvl-${esc(th.level)}">◆ ${esc(th.level.toUpperCase())}</div>` +
    `<div class="treason">${esc((th.reasons || [])[0] || "")}</div>`;
  $("tmThreat").title = (th.reasons || []).join("\n");
  const empty = $("tmEmpty");
  const geoMissing = ((d.geo || {}).city || {}).error;
  if (!(d.ips || []).length) {
    empty.hidden = false;
    empty.innerHTML = d.window === "live"
      ? "Nothing in the last 15 minutes. Try <b>1 hour</b> or <b>24 hours</b>."
      : `No attacks recorded in this window.${(d.firewall || {}).enabled ? "" : "<br>Connect pfSense to see every connection your firewall blocks."}`;
  } else if (geoMissing) {
    empty.hidden = false;
    empty.innerHTML = `${fmtN(d.ip_count)} attacking sources, but no GeoIP database yet — they can't be placed on the map.`;
  } else empty.hidden = true;
  $("tmClock").hidden = d.window !== "live" || !(d.replay || []).length;
  $("tmFoot").innerHTML = tmFeedStatus(d.firewall || {}, d.geo || {});

  const fwOn = (d.firewall || {}).enabled;
  const kpi = (label, val, sub, cls) =>
    `<div class="card kpi"><div class="kl">${label}</div>` +
    `<div class="kv ${cls}">${val.toLocaleString()}</div><div class="ks">${sub}</div></div>`;
  $("tmKpis").innerHTML =
    (fwOn ? kpi("Blocked · 1h", t.blocks_1h || 0, "inbound connections dropped by the firewall", "c-block") : "") +
    kpi("Attacker IPs · 1h", t.ips_1h || 0, "distinct sources", "c-warn") +
    (fwOn ? kpi("Blocked · 24h", t.blocks_24h || 0, t.blocks_hourly_avg == null
      ? "on the WAN · still learning the usual rate"
      : `on the WAN · ~${fmtN(Math.round(t.blocks_hourly_avg))}/h usual`, "c-block") : "") +
    (fwOn ? kpi("IDS alerts · 24h", t.ids_24h || 0, "Snort / Suricata, from the internet", "c-ids") : "") +
    kpi("Edge detections · 24h", t.edge_24h || 0, "probes · scans · floods at the proxy", "c-edge");

  const countries = (d.countries || []).slice(0, 10);
  $("tmCountries").innerHTML = tmBars(countries,
    c => `${tmFlag(c.cc)} ${esc(c.country)}`, c => c.hits, c => `${c.ips} IP${c.ips === 1 ? "" : "s"}`) ||
    `<div class="empty">No sources in this window.</div>`;
  $("tmPorts").innerHTML = tmBars((d.ports || []).slice(0, 10),
    p => `<span class="mono">${esc(p.port)}</span> <span class="muted">${esc((p.proto || "").toUpperCase())}${tmService(p.port) ? " · " + esc(tmService(p.port)) : ""}</span>`,
    p => p.hits) ||
    `<div class="empty">${fwOn ? "No blocked ports in this window." : "Targeted ports come from the firewall feed."}</div>`;
  $("tmFeed").innerHTML = (d.feed || []).slice(0, 14).map(e => {
    const [word, cls] = TM_KIND[e.kind] || ["?", ""];
    const what = e.kind === "edge" ? esc(e.rule)
      : e.kind === "ids" ? esc(e.sig || "IDS alert")
      : e.dport != null ? esc(tmPort(e.dport, e.proto)) : esc((e.proto || "").toUpperCase());
    return `<div class="feedrow"><span class="ft">${new Date(e.ts * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"})}</span>
      <span class="kchip ${cls}">${word}</span><span class="fw" title="${what}">${what}${e.count > 1 ? ` ×${e.count}` : ""}</span>
      <span class="fc">${tmFlag(e.cc)} ${ipLink(e.ip)}</span></div>`;
  }).join("") || `<div class="empty">Quiet.</div>`;

  const rows = (d.ips || []).slice(0, 50).map(p => `<tr>
      <td>${ipLink(p.ip)}</td><td>${tmFlag(p.cc)} ${esc([p.city, p.country].filter(Boolean).join(", ") || "–")}</td>
      <td class="org" title="${esc(p.org || "")}">${esc(p.org || "–")}</td>
      <td class="num c-block">${p.block ? fmtN(p.block) : "–"}</td><td class="num c-ids">${p.ids ? fmtN(p.ids) : "–"}</td>
      <td class="num c-edge">${p.edge ? fmtN(p.edge) : "–"}</td><td class="n">${fmtAgo(p.last)}</td>
      <td>${abuseLink(p.ip)}</td></tr>`).join("");
  $("tmTop").innerHTML = rows
    ? `<table><thead><tr><th>IP</th><th>Location</th><th>Provider</th><th>Blocked</th><th>IDS</th><th>Edge</th><th>Last</th><th>Check</th></tr></thead><tbody>${rows}</tbody></table>`
    : `<div class="empty">No attacking sources in this window.</div>`;

  if (TM) {
    TM.setData(d);
    if (TM.selected) tmShowInfo(TM.selected);
  }
}

async function tmLoad() {
  try { tmRender(await jget(`api/threatmap?window=${tmWin}`)); }
  catch (e) { if ($("tmEmpty")) { $("tmEmpty").hidden = false; $("tmEmpty").textContent = `Threat map unavailable (${e.message || e}).`; } }
}

function tmMount() {
  if (TM) TM.destroy();
  TM = new ThreatMap($("tmMap"), {
    onSelect: p => tmShowInfo(p),
    onReplay: f => {
      const c = $("tmClock");
      if (!c || !tmData || c.hidden) return;
      const span = tmData.span || 900, at = tmData.now - span + f * span;
      const txt = `▶ replaying the last 15 min · ${new Date(at * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"})}`;
      if (c.textContent !== txt) c.textContent = txt;
    },
  });
  document.querySelectorAll("#tmWin button").forEach(b => {
    b.classList.toggle("on", b.dataset.w === tmWin);
    b.addEventListener("click", () => {
      tmWin = b.dataset.w;
      try { localStorage.setItem(TM_WIN_KEY, tmWin); } catch (e) {}
      document.querySelectorAll("#tmWin button").forEach(x => x.classList.toggle("on", x === b));
      $("tmCountriesHead").textContent = `Countries · ${tmWin === "live" ? "15 min" : tmWin}`;
      tmShowInfo(null); if (TM) TM.selected = null;
      tmLoad();
    });
  });
  $("tmFull").addEventListener("click", () => {
    const st = $("tmStage");
    if (document.fullscreenElement) document.exitFullscreen();
    else if (st.requestFullscreen) st.requestFullscreen().catch(() => {});
  });
  if (!tmTimer) tmTimer = setInterval(() => {
    // live mode keeps its replay fresh between the page's 30s refreshes
    if (current && current.name === "overview" && tmWin === "live" && !document.hidden) tmLoad();
  }, 15000);
}

/* ---------- overview ---------- */
const CAT_META = {
  edge:   {label: "EDGE",   sub: "proxy & app traffic", go: () => nav("events", {cat: "edge"})},
  host:   {label: "HOST",   sub: "ssh · processes · docker", go: () => nav("host")},
  files:  {label: "FILES",  sub: "webshells · canaries", go: () => nav("host", {cat: "files"})},
  cve:    {label: "CVE",    sub: "image vulnerabilities", go: () => nav("vulns")},
  // With events (kernel or self-check), open them; when a self-check is failing,
  // or there is nothing to list, the System page is the place to look.
  system: {label: "SYSTEM", sub: "self-checks · kernel",
           go: c => (c && c.count && !c.state) ? nav("events", {cat: "system"}) : nav("system")},
};
// Severity means "this needs YOU", not "a lot happened". High-severity events that
// were auto-banned/blocked are a defence SUCCESS — showing CRITICAL for them is how
// a dashboard teaches you to ignore it. Only unhandled events escalate.
function catState(c) {
  if (c.state) return c.state;                       // server-decided (cve/system)
  if (c.unhandled) return ["NEEDS REVIEW", "st-critical", "on-crit"];
  if (c.high) return ["DEFENDED", "st-secure", "on-good"];   // detected + blocked
  if (c.medium) return ["WATCH", "st-watch", "on-warn"];
  if (c.low) return ["WATCH", "st-watch", "on-warn"];
  return ["NOMINAL", "st-secure", "on-good"];
}

// Say what actually happened, and name the rule that DROVE the state (not merely
// the most frequent one — that used to label a CRITICAL tile with a medium rule).
function catSub(c) {
  if (c.unhandled) {
    return `${c.unhandled} need${c.unhandled === 1 ? "s" : ""} review` +
           (c.top_unhandled ? ` · ${c.top_unhandled}` : "");
  }
  if (c.handled) return `${c.handled} blocked · nothing to action`;
  if (c.count) return `${c.count} event${c.count === 1 ? "" : "s"}` +
                      (c.top ? ` · ${c.top}` : "");
  return "no events";
}

function renderStatus(ov, sum, hours) {
  if (sum.auth) $("logoutForm").style.display = "block";
  const high = (sum.severities || {}).high || 0;
  const badge = $("navHigh");
  badge.style.display = high ? "" : "none"; badge.textContent = high;

  const t = ov.threat || {};
  const lamp = `<span class="statuslamp lamp-${esc(t.level || "low")}"><i></i>${esc((t.level || "low").toUpperCase())}</span>`;
  const facts = {};
  const cats = Object.entries(CAT_META).map(([key, meta]) => {
    const c = facts[key] = Object.assign({}, (ov.categories || {})[key]);
    // server sends facts; presentation overrides for the two special cards
    if (key === "cve" && ov.kev) {
      c.state = ["KEV RISK", "st-critical", "on-crit"];
      c.sub = `${ov.kev} actively exploited — patch first`;
    }
    if (key === "system" && ov.health_ok === false) {
      c.state = ["DEGRADED", "st-alert", "on-serious"];
      c.sub = "self-check failing — see System";
    }
    const [word, cls, seg] = catState(c);
    const total = c.count || 0;
    const lit = c.state ? 8
      : total ? Math.min(8, Math.ceil(Math.log2(total + 1)) + (c.unhandled ? 4 : c.medium ? 2 : 0))
      : 1;   // healthy heartbeat: one lit segment
    const segClass = total || c.state ? seg : "on-good";
    const segs = Array.from({length: 8}, (_, i) =>
      `<i class="${i < lit ? segClass : ""}"></i>`).join("");
    const sub = c.sub || (total || c.state ? catSub(c) : meta.sub);
    return `<div class="card catcard" data-cat="${key}">
      <div class="catname">${meta.label}</div>
      <div class="catstate ${cls}">${word}</div>
      <div class="catsub">${esc(sub)}</div>
      <div class="catbar">${segs}</div></div>`;
  }).join("");

  const recent = (ov.recent || []).map(e =>
    `<div class="row"><span>${chip(e.severity)} <span class="mono">${esc(e.rule)}</span> ${ipLink(e.ip)}</span>` +
    `<span class="n">${fmtAgo(e.ts)}</span></div>`).join("");

  $("ovStatus").innerHTML =
    `<div class="card" id="threatBanner">${lamp}
       <div class="headline">${esc(t.headline || "No anomalies requiring attention.")}</div>
       <div class="quick">
         <span><b>${fmtN(sum.requests)}</b>requests</span>
         <span><b>${fmtN(sum.unique_ips)}</b>unique IPs</span>
         <span><b>${fmtN(Object.values(sum.severities || {}).reduce((a, b) => a + b, 0))}</b>events</span>
         <span><b>${ov.bans ?? 0}</b>bans active</span>
       </div></div>` +
    `<div class="catgrid">${cats}</div>` +
    `<div class="grid2">
       <div class="card"><h2>Traffic · ${sum.bucket_minutes}-min buckets</h2>
         <svg id="ovChart" width="100%" height="190"></svg></div>
       <div class="card"><h2>Recent activity</h2>
         <div class="list">${recent || `<div class="empty">Quiet out there.</div>`}</div></div>
     </div>`;
  drawBars($("ovChart"), sum.series || [], hours);
  document.querySelectorAll(".catcard").forEach(el =>
    el.addEventListener("click", () => CAT_META[el.dataset.cat].go(facts[el.dataset.cat])));
}

async function loadStatus() {
  const hours = hoursSel();
  const [ov, sum] = await Promise.all([
    jget(`api/overview?hours=${hours}`), jget(`api/summary?hours=${hours}`)]);
  renderStatus(ov, sum, hours);
}

VIEWS.overview = {
  title: "Overview",
  async render() {
    $("view").innerHTML =
      `<section class="card tmcard">
         <div class="cardhead"><h2>◎ Attacks on the house</h2><div class="spacer"></div>
           <div class="seg" id="tmWin"><button data-w="live">Live</button><button data-w="1h">1 hour</button><button data-w="24h">24 hours</button></div>
           <button id="tmFull" title="Fullscreen"><svg class="ico" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path d="M1 4V1h3M8 1h3v3M11 8v3H8M4 11H1V8"/></svg>Fullscreen</button></div>
         <div class="tmstage" id="tmStage">
           <div id="tmMap"></div>
           <div class="tmov tl" id="tmStats"></div>
           <div class="tmov tr" id="tmThreat"></div>
           <div class="tmov bl" id="tmLegend">
             <span><i class="lg k-home"></i>Home</span><span><i class="lg k-block"></i>Blocked by firewall</span>
             <span><i class="lg k-ids"></i>IDS alert</span><span><i class="lg k-edge"></i>Edge detection</span></div>
           <div class="tmov br" id="tmInfo" hidden></div>
           <div class="tmov bc" id="tmClock" hidden></div>
           <div class="tmov mid" id="tmEmpty" hidden></div>
         </div>
         <div class="tmfoot" id="tmFoot"></div>
       </section>
       <div class="kpis" id="tmKpis"></div>
       <div class="tmdetail">
         <div class="card"><h2 id="tmCountriesHead">Countries · ${tmWin === "live" ? "15 min" : tmWin}</h2><div id="tmCountries"></div></div>
         <div class="card"><h2>Targeted ports</h2><div id="tmPorts"></div></div>
         <div class="card"><h2>Live feed</h2><div id="tmFeed" class="feed"></div></div>
       </div>
       <div class="card" style="margin-bottom:18px"><h2>Most active sources</h2><div class="tablewrap" id="tmTop"></div></div>
       <h3 class="sechead">Security status</h3>
       <div id="ovStatus"><div class="empty">Loading…</div></div>`;
    tmMount();
    await Promise.all([tmLoad(), loadStatus()]);
  },
  async refresh() {   // in place: keeps the map (and its animation) alive
    await Promise.all([tmLoad(), loadStatus()]);
  },
};

/* ---------- events (shared by Events + Host views) ---------- */
// Build the mute scope for an event: an IP event mutes by IP; a process event
// (dropper/reverse_shell/…) mutes by an editable detail substring (e.g. your own
// installer URL); otherwise by host, or the whole rule as a last resort.
function eventMuteScope(e) {
  if (e.ip && e.ip !== "-") return {rule: e.rule, field: "ip", value: e.ip};
  const proc = ["dropper", "reverse_shell", "crypto_miner", "exec_suspicious", "exec_deleted", "egress_new"];
  if (proc.includes(e.rule) && e.detail) {
    const url = (e.detail.match(/https?:\/\/[^\s|"']+/) || [])[0];
    const suggested = url || e.detail.replace(/pid \d+/i, "").replace(/\s+/g, " ").trim().slice(0, 80);
    const v = prompt(`Mute "${e.rule}" alerts whose detail contains:`, suggested);
    return (v && v.trim()) ? {rule: e.rule, field: "detail", value: v.trim()} : null;
  }
  if (e.host) {
    if (!confirm(`Stop alerting on "${e.rule}" from host "${e.host}"?`)) return null;
    return {rule: e.rule, field: "host", value: e.host};
  }
  if (!confirm(`Stop alerting on ALL "${e.rule}" events?`)) return null;
  return {rule: e.rule, field: "*", value: ""};
}

async function renderEventTable(params, opts) {
  const hours = hoursSel();
  const q = new URLSearchParams({hours, limit: 400});
  ["severity", "rule", "ip", "q", "cat", "device"].forEach(k => { const v = params.get(k); if (v) q.set(k, v); });
  if (opts.forceCat) q.set("cat", opts.forceCat);
  const [data, fleet] = await Promise.all([jget(`api/events?${q}`), jget("api/devices").catch(() => ({devices: [], count: 0}))]);
  const rules = [...new Set(data.events.map(e => e.rule))].sort();
  const multi = (fleet.count || 0) > 1;   // only surface device UI on a real fleet
  const hasIp = e => e.ip && e.ip !== "-";
  const bstyle = 'style="font-size:11px;padding:2px 6px;margin-left:3px"';
  const rows = data.events.map((e, idx) =>
    `<tr><td class="mono" style="white-space:nowrap">${fmtT(e.ts)}</td><td>${chip(e.severity)}</td>` +
    `<td><span class="rulechip" data-rule="${esc(e.rule)}">${esc(e.rule)}</span></td>` +
    (multi ? `<td><span class="rulechip" data-dev="${esc(e.device || "")}">${esc(e.device || "—")}</span></td>` : "") +
    `<td>${ipLink(e.ip)}</td><td>${esc(e.host)}</td>` +
    `<td class="path" title="${esc(e.path)}">${esc(e.path)}</td>` +
    `<td style="font-size:12.5px;color:var(--ink2)">${esc(e.detail)}${e.alerted ? " 🔔" : ""}</td>` +
    `<td class="mono">${e.count}</td>` +
    `<td class="rowacts" style="white-space:nowrap;text-align:right">` +
    (hasIp(e) ? `<button class="danger" data-ban="${idx}" ${bstyle} title="ban this IP">ban</button>` +
                `<button data-allow="${idx}" ${bstyle} title="never ban this IP">allow</button>` : "") +
    `<button data-mute="${idx}" ${bstyle} title="stop alerting on this (still logged)">mute</button>` +
    `</td></tr>`).join("");
  const ncol = multi ? 10 : 9;

  $("view").innerHTML =
    `<div class="card">
      <div class="filters">
        <select id="fSev">
          <option value="">All severities</option>
          ${["high","medium","low","info"].map(s => `<option ${params.get("severity") === s ? "selected" : ""}>${s}</option>`).join("")}
        </select>
        <select id="fRule">
          <option value="">All rules</option>
          ${rules.map(r => `<option ${params.get("rule") === r ? "selected" : ""}>${esc(r)}</option>`).join("")}
        </select>
        ${multi ? `<select id="fDev"><option value="">All devices</option>${
          fleet.devices.map(d => `<option ${params.get("device") === d.device ? "selected" : ""}>${esc(d.device)}</option>`).join("")}</select>` : ""}
        <input type="text" id="fQ" placeholder="search path / detail / host…" value="${esc(params.get("q") || "")}">
        ${params.get("cat") && !opts.forceCat ? `<span class="tag">category: ${esc(params.get("cat"))}</span><button id="fClearCat">✕</button>` : ""}
        <span class="rules" style="margin-left:auto">${data.events.length} shown</span>
      </div>
      <div class="tablewrap"><table>
        <thead><tr><th>Time</th><th>Sev</th><th>Rule</th>${multi ? "<th>Device</th>" : ""}<th>IP</th><th>Host</th><th>Path</th><th>Detail</th><th>N</th><th></th></tr></thead>
        <tbody>${rows || `<tr><td colspan="${ncol}" class="empty">No events match.</td></tr>`}</tbody>
      </table></div>
    </div>`;

  const upd = patch => {
    const p = Object.fromEntries(params);
    Object.assign(p, patch);
    Object.keys(p).forEach(k => { if (!p[k]) delete p[k]; });
    nav(opts.viewName, p);
  };
  $("fSev").addEventListener("change", () => upd({severity: $("fSev").value}));
  $("fRule").addEventListener("change", () => upd({rule: $("fRule").value}));
  const fd = $("fDev"); if (fd) fd.addEventListener("change", () => upd({device: fd.value}));
  let deb;
  $("fQ").addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(() => upd({q: $("fQ").value}), 450); });
  const cc = $("fClearCat"); if (cc) cc.addEventListener("click", () => upd({cat: ""}));
  document.querySelectorAll(".rulechip").forEach(el =>
    el.addEventListener("click", () => upd(el.dataset.dev !== undefined ? {device: el.dataset.dev} : {rule: el.dataset.rule})));

  // inline row actions: ban / allowlist an IP, or mute a false-positive alert type
  const done = (el, txt) => { el.textContent = txt; el.disabled = true; };
  document.querySelectorAll("[data-ban]").forEach(el => el.addEventListener("click", async () => {
    const e = data.events[+el.dataset.ban];
    if (!confirm(`Ban ${e.ip}?`)) return;
    const r = await jpost("api/ban", {ip: e.ip}); done(el, r.ok ? "banned ✓" : "✗");
  }));
  document.querySelectorAll("[data-allow]").forEach(el => el.addEventListener("click", async () => {
    const e = data.events[+el.dataset.allow];
    const r = await jpost("api/allowlist", {entry: e.ip, action: "add"}); done(el, r.ok ? "allowed ✓" : "✗");
  }));
  document.querySelectorAll("[data-mute]").forEach(el => el.addEventListener("click", async () => {
    const m = eventMuteScope(data.events[+el.dataset.mute]);
    if (!m) return;
    const r = await jpost("api/mute", m); done(el, r.ok ? "muted ✓" : "✗");
  }));
}
VIEWS.events = { title: "Events", render: p => renderEventTable(p, {viewName: "events"}) };
VIEWS.host = { title: "Host / EDR", render: p => renderEventTable(p, {viewName: "host", forceCat: p.get("cat") || "host,files"}) };

/* ---------- bans ---------- */
VIEWS.bans = {
  title: "Bans",
  async render() {
    const d = await jget("api/bans");
    const rows = d.bans.map(b =>
      `<tr><td>${ipLink(b.ip)}</td><td class="mono">${esc(b.rule)}</td>` +
      `<td style="font-size:12.5px;color:var(--ink2)">${esc(b.reason || "")}</td>` +
      `<td class="mono">${esc(b.banned_by)}</td><td class="mono" style="white-space:nowrap">${fmtT(b.expires)}</td>` +
      `<td><button class="danger" data-unban="${esc(b.ip)}">unban</button></td></tr>`).join("");
    $("view").innerHTML =
      `<div class="card">
        <div class="cardhead"><h2>Active bans</h2>
          <span class="tag">${d.autoban ? "auto-ban ON" : "auto-ban OFF"}</span>
          <div class="spacer"></div>
          <input type="text" id="banIp" placeholder="IP to ban" spellcheck="false" style="width:170px">
          <button id="banBtn" class="danger">Ban 24h</button>
        </div>
        <div class="tablewrap"><table>
          <thead><tr><th>IP</th><th>Rule</th><th>Reason</th><th>By</th><th>Expires</th><th></th></tr></thead>
          <tbody>${rows || `<tr><td colspan="6" class="empty">No active bans.</td></tr>`}</tbody>
        </table></div>
      </div>`;
    document.querySelectorAll("[data-unban]").forEach(el =>
      el.addEventListener("click", async () => { await jpost("api/unban", {ip: el.dataset.unban}); route(); }));
    $("banBtn").addEventListener("click", async () => {
      const ip = $("banIp").value.trim(); if (!ip) return;
      const res = await jpost("api/ban", {ip});
      if (!res.ok) alert(res.message);
      route();
    });
  },
};

/* ---------- self-heal (kernwatch) ---------- */
VIEWS.selfheal = {
  title: "Self-heal",
  async render() {
    const d = await jget("api/remediations").catch(() => ({remediations: [], enabled: false}));
    const rz = { resolved: "msg-ok", ok: "msg-ok", advisory: "", unresolved: "msg-err", failed: "msg-err", skipped: "" };
    const rows = (d.remediations || []).map(r =>
      `<tr><td class="mono" style="white-space:nowrap">${fmtT(r.ts)}</td>` +
      `<td><span class="rulechip">${esc(r.category)}</span></td>` +
      `<td>${chip(r.severity)}</td>` +
      `<td style="font-size:12.5px">${esc(r.trigger || "")}</td>` +
      `<td class="mono">${esc(r.action || "")}</td>` +
      `<td class="${rz[r.result] || ""}">${esc(r.result || "")}</td>` +
      `<td style="font-size:12px;color:var(--ink2)">${esc(r.detail || "")}${r.snapshot ? ` <span class="tag" title="${esc(r.snapshot)}">📸 snapshot</span>` : ""}</td></tr>`).join("");
    $("view").innerHTML =
      `<div class="card">
        <div class="cardhead"><h2>Host self-heal &amp; hang watch</h2>
          <span class="tag">${d.enabled ? "watching" : "off"}</span>
          <span class="tag">${d.snapshot ? "snapshots on" : "snapshots off"}</span>
          <span class="tag" style="${d.autofix ? "background:var(--warn,#b8860b);color:#fff" : ""}">${d.autofix ? "auto-fix ON" : "auto-fix off (detect-only)"}</span>
          <div class="spacer"></div>
          <button id="snapNow">Snapshot now</button></div>
        <div class="sethelp">Watches the kernel log + resources for anything that precedes a hang (IOMMU/MCE/lockups/OOM/storage/thermal/disk/memory). On a high-severity precursor it captures a forensic snapshot so a freeze isn't a black hole. Hardware faults get an <b>advisory</b>; safe fixes (disk/failed-units) run only if you enable <span class="mono">kernwatch.autofix</span>. <span id="snapMsg"></span></div>
        <div class="tablewrap"><table>
          <thead><tr><th>Time</th><th>Category</th><th>Sev</th><th>Trigger</th><th>Action</th><th>Result</th><th>Detail</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="7" class="empty">Nothing detected — no hang-precursors or faults recorded. 🎉</td></tr>`}</tbody>
        </table></div>
      </div>`;
    $("snapNow").addEventListener("click", async () => {
      $("snapNow").disabled = true; $("snapMsg").textContent = "capturing…";
      const r = await jpost("api/remediations/snapshot", {});
      $("snapNow").disabled = false;
      $("snapMsg").innerHTML = r.ok ? `<span class="msg-ok">saved ${esc(r.path)}</span>` : `<span class="msg-err">failed</span>`;
    });
  },
};

/* ---------- log sources ---------- */
VIEWS.sources = {
  title: "Log sources",
  async render() {
    const d = await jget("api/logsources");
    const rows = (d.sources || []).map(s => {
      const tags = (s.primary ? `<span class="tag">primary</span>` : "") +
                   (s.managed || s.primary ? "" : `<span class="tag">yaml</span>`);
      const rm = s.managed ? `<button class="danger" data-rmsrc="${esc(s.path)}">remove</button>`
                           : `<span class="rules" title="edit secwatch.yaml to change this">—</span>`;
      return `<tr><td><span class="dot ${s.live ? "on" : "off"}"></span><b>${esc(s.name)}</b>${tags}</td>` +
        `<td class="path" title="${esc(s.path)}">${esc(s.path)}</td><td class="mono">${esc(s.type)}</td>` +
        `<td class="mono">${(s.records || 0).toLocaleString()}</td>` +
        `<td class="mono" style="white-space:nowrap">${fmtAgo(s.last_ts)}</td><td>${rm}</td></tr>`;
    }).join("");
    $("view").innerHTML =
      `<div class="card">
        <div class="cardhead"><h2>Watched sources</h2><span class="rules">${(d.sources || []).length} watched</span>
          <div class="spacer"></div>
          <button id="scanBtn">Scan for logs</button>
          <button id="addSourceBtn">+ Add local app</button></div>
        <div class="tablewrap"><table>
          <thead><tr><th>Name</th><th>Path</th><th>Format</th><th>Lines</th><th>Last activity</th><th></th></tr></thead>
          <tbody>${rows || `<tr><td colspan="6" class="empty">No sources.</td></tr>`}</tbody>
        </table></div>
        <div id="scanResults" style="display:none;margin-top:12px;border-top:1px solid var(--grid);padding-top:10px"></div>
        <form id="addSourceForm" style="display:none;margin-top:12px;border-top:1px solid var(--grid);padding-top:12px">
          <div class="formgrid">
            <label>Name<input id="srcName" placeholder="gitea" spellcheck="false"></label>
            <label>Log file path<input id="srcPath" placeholder="/var/log/nginx/gitea.access.log" spellcheck="false"></label>
            <label>Format
              <select id="srcType">
                <option value="traefik">traefik (JSON)</option><option value="nginx">nginx (combined)</option>
                <option value="caddy">caddy (JSON)</option><option value="regex">regex (custom)</option>
              </select></label>
          </div>
          <label id="srcRegexWrap" class="formcol" style="display:none;margin-top:8px">Regex (named groups; needs (?P&lt;ip&gt;…))
            <input id="srcRegex" spellcheck="false"></label>
          <div class="formrow">
            <button type="submit" id="srcSave">Add source</button>
            <button type="button" id="srcCancel">Cancel</button>
            <span id="srcMsg"></span></div>
        </form>
      </div>`;
    document.querySelectorAll("[data-rmsrc]").forEach(el =>
      el.addEventListener("click", async () => {
        if (!confirm("Stop watching this log source?")) return;
        await jpost("api/logsources/remove", {path: el.dataset.rmsrc}); route();
      }));
    $("addSourceBtn").addEventListener("click", () => {
      const f = $("addSourceForm");
      f.style.display = f.style.display === "none" ? "block" : "none";
    });
    $("srcCancel").addEventListener("click", () => $("addSourceForm").style.display = "none");
    $("srcType").addEventListener("change", () =>
      $("srcRegexWrap").style.display = $("srcType").value === "regex" ? "flex" : "none");
    $("addSourceForm").addEventListener("submit", async e => {
      e.preventDefault();
      $("srcSave").disabled = true;
      const res = await jpost("api/logsources", {name: $("srcName").value, path: $("srcPath").value,
        type: $("srcType").value, regex: $("srcRegex").value});
      $("srcSave").disabled = false;
      $("srcMsg").textContent = res.message || (res.ok ? "Added." : "Failed.");
      $("srcMsg").className = res.ok ? "msg-ok" : "msg-err";
      if (res.ok) setTimeout(route, 600);
    });
    $("scanBtn").addEventListener("click", async () => {
      $("scanBtn").disabled = true; $("scanBtn").textContent = "Scanning…";
      const r = await jpost("api/logsources/scan");
      $("scanBtn").disabled = false; $("scanBtn").textContent = "Scan for logs";
      const cands = r.candidates || [], box = $("scanResults");
      box.style.display = "block";
      if (!cands.length) { box.innerHTML = `<div class="empty">No new log files found — already watching everything auto-detectable.</div>`; return; }
      box.innerHTML =
        `<div class="cardhead"><h2>Found ${cands.length} candidate(s) — review and add</h2>
          <div class="spacer"></div><button id="addAllScan">Add all</button></div>` +
        cands.map((c, i) => `<div class="scanrow">
          <div class="meta"><span class="tag">${esc(c.type)}</span> <b>${esc(c.name)}</b>
            <div class="rules">${esc(c.path)}</div>
            <div class="samp" title="${esc(c.sample || "")}">${esc(c.sample || "")}</div></div>
          <button data-addscan="${i}">Add</button></div>`).join("");
      $("addAllScan").addEventListener("click", async e2 => {
        e2.target.disabled = true;
        for (const c of cands) await jpost("api/logsources", {name: c.name, path: c.path, type: c.type, regex: ""});
        route();
      });
      box.querySelectorAll("[data-addscan]").forEach(btn => btn.addEventListener("click", async () => {
        const c = cands[+btn.dataset.addscan];
        btn.disabled = true;
        const res = await jpost("api/logsources", {name: c.name, path: c.path, type: c.type, regex: ""});
        btn.textContent = res.ok ? "Added ✓" : "Add";
        if (!res.ok) { btn.disabled = false; alert(res.message || "failed"); }
      }));
    });
  },
};

/* ---------- vulnerabilities ---------- */
VIEWS.vulns = {
  title: "Vulnerabilities",
  async render() {
    const v = await jget("api/vulnerabilities");
    if (!v.total) { $("view").innerHTML = `<div class="card"><div class="empty">No findings yet — the scan (host OS packages + any container images) runs on a schedule; give it a few minutes on first boot while it fetches the vuln database.</div></div>`; return; }
    const kevRows = v.vulnerabilities.filter(r => r.in_kev).slice(0, 12).map(r =>
      `<div class="finding sev-high"><div class="ft">${esc(r.cve)} — ${esc(r.image)}</div>
       <div class="fa">${esc(r.pkg)} ${esc(r.installed)} · ${r.fixed ? "fix: " + esc(r.fixed) : "no fix yet"}</div></div>`).join("");
    const imgRows = (v.by_image || []).map(s => `<div class="row"><span class="mono">${esc(s.image)}</span>
        <span class="n">${s.findings} findings${s.critical ? " · " + s.critical + " critical" : ""}${s.kev ? " · " + s.kev + " KEV" : ""}</span></div>`).join("");
    $("view").innerHTML =
      `<div class="card" style="margin-bottom:12px">
        <div class="cardhead">
          <span class="statuslamp ${v.kev ? "lamp-high" : "lamp-low"}"><i></i>${v.kev ? v.kev + " ACTIVELY EXPLOITED" : "NONE EXPLOITED"}</span>
          <span class="rules">${v.total} high/critical findings across running images</span></div>
        ${kevRows ? `<div class="dsec" style="margin-top:8px;font-size:10.5px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);font-family:var(--mono)">Actively exploited — patch first</div>${kevRows}` : ""}
      </div>
      <div class="card"><h2>By image</h2><div class="list">${imgRows}</div>
        <div class="ai-note">Trivy scan cross-referenced with CISA KEV. KEV findings alert; the rest are informational.</div></div>`;
  },
};

/* ---------- AI analysis ---------- */
const THREAT_LABEL = {low: "Low", guarded: "Guarded", elevated: "Elevated", high: "High", critical: "Critical"};
VIEWS.analysis = {
  title: "AI analysis",
  async render() {
    const a = await jget("api/analysis/latest");
    if (a.enabled === false) {
      $("view").innerHTML = `<div class="card"><div class="empty">LLM analysis is disabled. Enable it with <span class="mono">llm.enabled: true</span> in secwatch.yaml — any OpenAI-compatible endpoint works (local Ollama/vLLM or a remote API).</div></div>`;
      return;
    }
    const lvl = a.threat_level || "guarded";
    let body;
    if (!a.result) {
      body = a.last_error ? `<div class="empty">Last run failed: ${esc(a.last_error)}</div>`
                          : `<div class="empty">No analysis yet — click "Analyze now".</div>`;
    } else {
      const r = a.result, m = r._meta || {};
      const findings = (r.findings || []).map(f =>
        `<div class="finding sev-${esc(f.severity || "info")}">
           <div class="ft">${esc(f.title || "")}</div>
           <div class="fa">${esc(f.assessment || "")}</div>
           <div class="fe">${esc(f.evidence || "")}</div></div>`).join("");
      const recs = (r.hardening_recommendations || []).map(x =>
        `<li><span class="pri pri-${esc(x.priority || "consider")}">${esc(x.priority || "")}</span>
           <span><b>${esc(x.action || "")}</b>${x.rationale ? " — " + esc(x.rationale) : ""}</span></li>`).join("");
      const watch = (r.watch_items || []).map(w => `<li><span></span><span>${esc(w)}</span></li>`).join("");
      body =
        `<div style="font-size:15px;font-weight:600;margin:4px 0 6px">${esc(r.headline || a.headline || "")}</div>` +
        `<div style="color:var(--ink2);margin-bottom:12px">${esc(r.traffic_summary || "")}</div>` +
        (findings ? `<h2>Findings</h2>${findings}` : "") +
        (recs ? `<h2 style="margin-top:12px">Hardening recommendations</h2><ul class="recs">${recs}</ul>` : "") +
        (watch ? `<h2 style="margin-top:12px">Watch items</h2><ul class="recs">${watch}</ul>` : "") +
        `<div class="ai-note">Model: ${esc(m.model || "local")} · ${m.requests_analyzed || "?"} requests · ${m.window_hours || "?"}h window. LLM-generated; verify before acting.</div>`;
    }
    $("view").innerHTML =
      `<div class="card">
        <div class="cardhead">
          <span class="statuslamp lamp-${esc(lvl)}"><i></i>${esc((THREAT_LABEL[lvl] || lvl).toUpperCase())}</span>
          <span class="rules">${a.running ? "analyzing…" : a.ts ? "as of " + fmtT(a.ts) : ""}</span>
          <div class="spacer"></div>
          <button id="analyzeBtn" ${a.running ? "disabled" : ""}>${a.running ? "Analyzing…" : "Analyze now"}</button>
        </div>${body}</div>`;
    $("analyzeBtn").addEventListener("click", async () => {
      $("analyzeBtn").disabled = true;
      await jpost("api/analysis/run");
      const started = Date.now();
      const poll = setInterval(async () => {
        const s = await jget("api/analysis/latest").catch(() => null);
        if ((s && !s.running) || Date.now() - started > 240000) {
          clearInterval(poll);
          if (current.name === "analysis") route();
        }
      }, 4000);
    });
  },
};

/* ---------- system ---------- */
VIEWS.system = {
  title: "System",
  async render() {
    const [h, u] = await Promise.all([jget("api/health"), jget("api/uiconfig")]);
    const checks = Object.entries(h.checks || {}).map(([name, c]) =>
      `<div class="checkrow"><span class="dot ${c.ok ? "on" : "off"}" style="${c.ok ? "" : "background:var(--crit)"}"></span>
        <span class="cname">${esc(name)}</span><span class="cmsg">${esc(c.detail || "")}</span></div>`).join("");
    const feat = (name, on, note) =>
      `<div class="checkrow"><span class="dot ${on ? "on" : "off"}"></span>
        <span class="cname">${esc(name)}</span><span class="cmsg">${on ? "enabled" : "off"}${note ? " · " + esc(note) : ""}</span></div>`;
    $("view").innerHTML =
      `<div class="gridrow" style="grid-template-columns:1fr 1fr">
        <div class="card">
          <div class="cardhead"><h2>Self-checks</h2>
            <span class="statuslamp ${h.status === "ok" ? "lamp-low" : "lamp-elevated"}"><i></i>${esc((h.status || "?").toUpperCase())}</span>
            <div class="spacer"></div><span class="rules">${h.checked ? "checked " + fmtAgo(h.checked) : ""}</span></div>
          ${checks || `<div class="empty">First check pending.</div>`}
          ${h.update_available ? `<div class="ai-note" style="color:var(--warn)">Update available: v${esc(h.latest_version)} (running v${esc(h.version)}). secwatch never auto-updates — pull when ready.</div>` : ""}
        </div>
        <div class="card"><h2>Configuration</h2>
          <dl class="kv">
            <dt>version</dt><dd>v${esc(u.version)}</dd>
            <dt>mode</dt><dd>${esc(u.mode)}</dd>
            <dt>ban actuator</dt><dd>${esc(u.ban_actuator)}${u.autoban ? " (auto-ban on)" : " (auto-ban OFF)"}</dd>
            <dt>log sources</dt><dd>${u.sources} watched</dd>
            <dt>dashboard auth</dt><dd>${u.auth ? "built-in login" : "off / proxy-managed"}</dd>
          </dl>
          <h2 style="margin-top:14px">Features</h2>
          ${feat("CVE scanning", u.cve)}${feat("LLM analysis", u.llm)}${feat("Crowd intel", u.crowd)}${feat("Audit (real-time exec)", u.audit)}
          <div class="ai-note">Config lives in secwatch.yaml — edit + restart to change. Log sources can be managed live from this UI.</div>
        </div>
      </div>`;
  },
};

/* ---------- cluster ---------- */
function unreachableBanner(nodes) {
  // only real peers that we tried to reach and couldn't (leaves are online:null by design)
  const down = nodes.filter(n => n.online === false);
  if (!down.length) return "";
  const rows = down.map(n => {
    const url = (n.node && n.node.url) || "";
    const refused = /refused/i.test(n.error || "");
    const why = refused ? "connection refused (firewall, or secwatch not listening)"
      : /timed out/i.test(n.error || "") ? "timed out (packets dropped — firewall or host down)"
      : (n.error || "unreachable");
    return `<div class="checkrow"><span class="cname">${esc((n.node && n.node.name) || "?")}</span>
      <span class="cmsg">${esc(url || "no url")} — ${esc(why)}</span></div>`;
  }).join("");
  const subnet = (() => {
    const u = down.map(n => (n.node && n.node.url) || "").find(Boolean) || "";
    const m = u.match(/\/\/(\d+\.\d+\.\d+)\.\d+/);
    return m ? m[1] + ".0/24" : "10.0.0.0/24";
  })();
  return `<div class="card" style="border-left:4px solid var(--warn,#b8860b);margin-top:12px">
    <div class="cardhead"><h2>⚠ ${down.length} peer${down.length > 1 ? "s" : ""} in the roster can't be reached</h2></div>
    <div class="sethelp">These nodes are members but this node can't open <span class="mono">:8931</span> to them, so their
      live stats and ban gossip won't flow. The roster still lists them; updates you push may still queue.</div>
    <div style="margin:8px 0">${rows}</div>
    <div class="sethelp"><b>On each unreachable node, check in order:</b>
      <ol style="margin:6px 0 0 18px;line-height:1.6">
        <li>Is secwatch running &amp; listening on all interfaces?<br>
          <span class="mono">systemctl is-active secwatch &amp;&amp; sudo ss -ltn 'sport = :8931'</span><br>
          If it shows <span class="mono">127.0.0.1:8931</span>, bind the LAN instead:
          <span class="mono">Environment=SECWATCH_HOST=0.0.0.0</span> in its unit, then restart.</li>
        <li>Is a host firewall blocking it? Allow the port <b>from the cluster subnet only</b>:<br>
          <span class="mono">sudo ufw allow from ${esc(subnet)} to any port 8931 proto tcp</span></li>
        <li>A <span class="tag">leaf</span> is push-only and never needs to be reachable — it's fine for it to stay firewalled.</li>
      </ol></div></div>`;
}
function verKey(v) { const p = (v || "0").split("."); return (parseInt(p[0]) || 0) * 1e6 + (parseInt(p[1]) || 0) * 1e3 + (parseInt(p[2]) || 0); }
function nodeCards(nodes, latest) {
  const dot = n => n.online === false ? `<span class="dot off"></span>`
    : n.online === null ? `<span class="dot" style="background:var(--muted)"></span>`
    : `<span class="dot on"></span>`;
  return nodes.map(n => {
    const node = n.node || {};
    const status = n.online === false ? "offline" : n.online === null ? "leaf" : "online";
    const v = n.version || node.version;
    const behind = v && latest && verKey(v) < verKey(latest);
    const verTag = v
      ? `<span class="tag" title="${behind ? "update available — latest is " + esc(latest) : "up to date"}" style="${behind ? "background:var(--warn,#b8860b);color:#fff" : ""}">v${esc(v)}${behind ? " ⬆" : ""}</span>`
      : `<span class="tag" title="version unknown">v?</span>`;
    return `<div class="card catcard" style="cursor:default">
      <div class="catname">${dot(n)}${esc(node.name || "?")} ${n.self ? `<span class="tag">this node</span>` : ""}${node.role === "leaf" ? `<span class="tag">leaf</span>` : ""}${verTag}</div>
      <div class="catstate ${n.online === false ? "st-alert" : n.high_24h ? "st-alert" : "st-secure"}">${status.toUpperCase()}</div>
      <div class="catsub">${n.online === false
        ? "unreachable — " + esc(/refused/i.test(n.error || "") ? "connection refused" : /timed out/i.test(n.error || "") ? "timed out" : "see warning above")
        : `${n.events_24h || 0} events · ${n.high_24h || 0} high · ${n.bans || 0} bans (24h)`}</div>
    </div>`;
  }).join("");
}
function secretBox(secret) {
  return `<div class="formrow"><input type="text" readonly value="${esc(secret)}" id="secretVal" style="width:340px" onclick="this.select()">
    <button id="copySecret">Copy</button>
    <span class="rules">share this with nodes that will join — treat it like a password</span></div>`;
}
function wireCopy() {
  const c = $("copySecret"); if (!c) return;
  c.addEventListener("click", () => { const i = $("secretVal"); i.select();
    try { navigator.clipboard.writeText(i.value); c.textContent = "Copied ✓"; } catch (e) { document.execCommand("copy"); } });
}
function renderClusterSetup(cfg) {
  $("view").innerHTML =
    `<div class="card" style="margin-bottom:12px"><div class="sethelp">
       Join this box to a <b>peer-to-peer cluster</b> — nodes share bans (a hit on one hardens all)
       and you can view the whole fleet from any peer. No central hub. Every node keeps defending itself.
     </div></div>
     <div class="card" style="margin-bottom:12px"><h2>This node</h2>
       <div class="setrow"><div class="setlabel"><b>Role</b><div class="sethelp">
         <b>peer</b> = full member (internal/trusted). <b>leaf</b> = push-only for an exposed box
         (contributes + pulls bans, but isn't readable by peers).</div></div>
         <div class="setctl"><select id="cRole">
           <option value="peer">peer</option><option value="leaf">leaf</option></select></div></div>
       <div class="setrow" id="cUrlRow"><div class="setlabel"><b>This node's URL</b>
         <div class="sethelp">How peers reach it, e.g. http://THIS-IP:8931 (a leaf can leave blank).</div></div>
         <div class="setctl"><input type="text" id="cUrl" placeholder="http://THIS-IP:8931" value="${esc(cfg.url || "")}" style="width:220px"></div></div>
     </div>
     <div class="gridrow" style="grid-template-columns:1fr 1fr">
       <div class="card"><h2>Create a new cluster</h2>
         <div class="sethelp">Start a cluster with this node as the first member. You'll get a secret to add others.</div>
         <div class="formrow"><button id="cCreate">Create cluster</button><span id="cCreateMsg"></span></div>
         <div id="cCreatedSecret"></div></div>
       <div class="card"><h2>Join an existing cluster</h2>
         <div class="formcol"><label>A peer's URL<input type="text" id="cJoinUrl" placeholder="http://PEER-IP:8931"></label>
           <label style="margin-top:8px">Shared secret<input type="password" id="cJoinSecret" placeholder="paste the secret"></label></div>
         <div class="formrow"><button id="cJoin">Join cluster</button><span id="cJoinMsg"></span></div></div>
     </div>`;
  const roleSel = $("cRole"); roleSel.value = (cfg.role === "leaf") ? "leaf" : "peer";
  const syncUrl = () => $("cUrlRow").style.display = roleSel.value === "leaf" ? "none" : "flex";
  roleSel.addEventListener("change", syncUrl); syncUrl();
  $("cCreate").addEventListener("click", async () => {
    $("cCreate").disabled = true; $("cCreateMsg").textContent = "Creating…";
    const res = await jpost("api/cluster/setup", {action: "create", role: roleSel.value, url: $("cUrl").value});
    $("cCreate").disabled = false; $("cCreateMsg").textContent = res.message || "";
    $("cCreateMsg").className = res.ok ? "msg-ok" : "msg-err";
    if (res.ok && res.secret) { $("cCreatedSecret").innerHTML = secretBox(res.secret); wireCopy();
      $("navCluster").style.display = ""; }
  });
  $("cJoin").addEventListener("click", async () => {
    $("cJoin").disabled = true; $("cJoinMsg").textContent = "Joining…";
    const res = await jpost("api/cluster/setup", {action: "join", role: roleSel.value, url: $("cUrl").value,
      peer_url: $("cJoinUrl").value, secret: $("cJoinSecret").value});
    $("cJoin").disabled = false; $("cJoinMsg").textContent = res.message || "";
    $("cJoinMsg").className = res.ok ? "msg-ok" : "msg-err";
    if (res.ok) setTimeout(() => route(), 1200);
  });
}
VIEWS.cluster = {
  title: "Cluster",
  async render() {
    const cfg = await jget("api/cluster/config");
    if (!cfg.enabled) { renderClusterSetup(cfg); return; }
    const d = await jget("api/cluster/overview").catch(() => ({nodes: [], self: cfg.name}));
    const nodes = d.nodes || [];
    const totBans = nodes.reduce((a, n) => a + (n.bans || 0), 0);
    const totHigh = nodes.reduce((a, n) => a + (n.high_24h || 0), 0);
    const peerRows = (cfg.peers || []).map(p =>
      `<div class="checkrow"><span class="cname">${esc(p.name)}</span>
        <span class="cmsg">${esc(p.role)} · ${esc(p.url || "—")}</span>
        <div class="spacer" style="flex:1"></div>
        <button class="danger" data-rmpeer="${esc(p.name)}">remove</button></div>`).join("");
    $("view").innerHTML =
      `<div class="card" id="threatBanner">
         <span class="statuslamp ${totHigh ? "lamp-elevated" : "lamp-low"}"><i></i>${nodes.length} NODE${nodes.length > 1 ? "S" : ""}</span>
         <div class="headline">P2P cluster · every node defends itself and shares bans. Viewing from <b>${esc(cfg.name)}</b> (${esc(cfg.role)}).</div>
         <div class="quick"><span><b>${nodes.filter(n => n.online !== false).length}</b>reachable</span>
           <span><b>${totHigh}</b>high (24h)</span><span><b>${totBans}</b>bans</span></div>
       </div>
       ${unreachableBanner(nodes)}
       <div class="catgrid">${nodeCards(nodes, d.latest_version)}</div>
       <div class="card" style="margin-top:12px"><div class="cardhead"><h2>Add a device</h2>
         <div class="spacer"></div>
         <select id="cEnrollRole"><option value="peer">peer</option><option value="leaf">leaf</option></select>
         <button id="cEnroll">Generate install command</button></div>
         <div class="sethelp">Run the generated one-liner on a new Linux box (as root) — it installs secwatch and auto-joins this cluster. Single-use, expires shortly. The command carries the cluster secret, so treat it like a password and only run it over your trusted network.</div>
         <div id="cEnrollOut" style="margin-top:8px"></div>
       </div>
       <div class="card" style="margin-top:12px" id="updCard"><div class="cardhead"><h2>Software updates</h2>
         <div class="spacer"></div><button id="uCheck">Check for updates</button></div>
         <div id="updBody"><div class="sethelp">Checking this node's version…</div></div>
       </div>
       <div class="card" style="margin-top:12px"><div class="cardhead"><h2>Manage cluster</h2>
         <div class="spacer"></div><button id="cReveal">Show secret</button>
         <button id="cLeave" class="danger">Leave cluster</button></div>
         <div class="checkrow" style="margin-top:6px"><span class="cname">This node's role</span>
           <div class="spacer" style="flex:1"></div>
           <select id="cRole">
             <option value="peer"${cfg.role === "peer" ? " selected" : ""}>peer — full member (reachable, viewable)</option>
             <option value="leaf"${cfg.role === "leaf" ? " selected" : ""}>leaf — push-only (firewalled / exposed box)</option>
           </select>
           <button id="cRoleSave">Save role</button><span id="cRoleMsg" class="cmsg"></span></div>
         <div class="sethelp">Persists to this node's config (no SSH needed). Switching to <b>leaf</b> makes it push-only and firewall-safe; to <b>peer</b> makes it reachable + viewable. Restart the service to fully apply.</div>
         <div id="cSecretReveal"></div>
         ${peerRows ? `<div style="margin-top:10px">${peerRows}</div>` : `<div class="empty">No peers yet — add a device above, or share the secret to join another node.</div>`}
       </div>`;
    wireUpdatePanel();
    $("cRoleSave").addEventListener("click", async () => {
      const role = $("cRole").value;
      if (role === cfg.role) { $("cRoleMsg").textContent = "already " + role; return; }
      $("cRoleSave").disabled = true; $("cRoleMsg").textContent = "saving…";
      const r = await jpost("api/cluster/setup", {action: "role", role});
      $("cRoleSave").disabled = false;
      $("cRoleMsg").innerHTML = r.ok
        ? `<span class="msg-ok">saved — restart the service to fully apply</span>`
        : `<span class="msg-err">${esc(r.message || "failed")}</span>`;
    });
    $("cEnroll").addEventListener("click", async () => {
      $("cEnroll").disabled = true;
      const r = await jpost("api/cluster/enroll", {role: $("cEnrollRole").value});
      $("cEnroll").disabled = false;
      if (!r.ok) { $("cEnrollOut").innerHTML = `<span class="msg-err">${esc(r.message)}</span>`; return; }
      $("cEnrollOut").innerHTML =
        `<div class="formrow"><input type="text" readonly value="${esc(r.command)}" id="enrollCmd" style="width:100%;font-family:var(--mono);font-size:12px" onclick="this.select()">
          <button id="copyEnroll">Copy</button></div>
         <div class="sethelp">Role: <b>${esc(r.role)}</b> · expires in ~${r.ttl_min} min · single-use.</div>`;
      const c = $("copyEnroll");
      c.addEventListener("click", () => { const i = $("enrollCmd"); i.select();
        try { navigator.clipboard.writeText(i.value); c.textContent = "Copied ✓"; } catch (e) { document.execCommand("copy"); } });
    });
    $("cReveal").addEventListener("click", async () => {
      const r = await jpost("api/cluster/reveal");
      $("cSecretReveal").innerHTML = secretBox(r.secret || ""); wireCopy();
    });
    $("cLeave").addEventListener("click", async () => {
      if (!confirm("Leave the cluster? This node keeps defending itself but stops sharing bans.")) return;
      await jpost("api/cluster/setup", {action: "leave"});
      $("navCluster").style.display = "none"; nav("overview");
    });
    document.querySelectorAll("[data-rmpeer]").forEach(el => el.addEventListener("click", async () => {
      await jpost("api/cluster/peer/remove", {name: el.dataset.rmpeer}); route();
    }));
  },
};

async function wireUpdatePanel() {
  const body = $("updBody"), btn = $("uCheck");
  async function load() {
    btn.disabled = true; btn.textContent = "Checking…";
    let s;
    try { s = await jget("api/update/status"); }
    catch (e) { body.innerHTML = `<span class="msg-err">Update check failed.</span>`; btn.disabled = false; btn.textContent = "Check for updates"; return; }
    btn.disabled = false; btn.textContent = "Check for updates";
    if (!s.supported) {
      body.innerHTML = `<div class="sethelp">Version <b>${esc(s.current)}</b>. ${esc(s.reason || "Self-update unavailable on this node.")}</div>`;
      return;
    }
    const behind = s.behind;
    const lamp = behind ? "lamp-elevated" : "lamp-low";
    const chan = s.channel ? ` <span class="tag" title="update channel">${esc(s.channel.split(" ")[0])}</span>` : "";
    const state = (behind
      ? `<b>${esc(s.latest)}</b> available — this node is <b>${s.behind_commits}</b> commit${s.behind_commits === 1 ? "" : "s"} behind.`
      : `Up to date.`) + chan;
    const fetchWarn = s.fetch_error ? `<div class="sethelp msg-err">Couldn't reach the origin: ${esc(s.fetch_error)}</div>` : "";
    let fleetBtn = "";
    if (s.cluster_role === "peer") {
      const dis = s.peer_count ? "" : "disabled";
      fleetBtn = `<button id="uFleet" ${dis} title="${s.peer_count ? "" : "no peers to push to"}">Update entire fleet</button>`;
    }
    body.innerHTML =
      `<div class="checkrow"><span class="statuslamp ${lamp}"><i></i>${esc(s.current)}</span>
         <span class="cmsg" style="margin-left:8px">${state}</span></div>
       ${fetchWarn}
       <div class="formrow" style="margin-top:10px">
         <button id="uSelf" ${behind ? "" : "disabled"}>${behind ? "Update this node" : "This node is current"}</button>
         ${fleetBtn}
         <span id="uMsg" class="cmsg"></span>
       </div>
       <div class="sethelp">Nodes are git checkouts — “update” pulls the latest release and restarts the service. ${s.cluster_role === "peer" ? "“Update entire fleet” pushes the update to every peer and leaf; leaves apply it on their next sync." : ""}</div>`;
    const self = $("uSelf");
    if (self && behind) self.addEventListener("click", async () => {
      if (!confirm("Update this node now? secwatch will pull the latest release and restart — the dashboard will blip for a few seconds.")) return;
      self.disabled = true; $("uMsg").textContent = "Updating…";
      const r = await jpost("api/update/self", {});
      $("uMsg").innerHTML = r.ok ? `<span class="msg-ok">${esc(r.message)}</span>` : `<span class="msg-err">${esc(r.message)}</span>`;
    });
    const fleet = $("uFleet");
    if (fleet) fleet.addEventListener("click", async () => {
      if (!confirm("Push this update to every other node in the cluster? Each will pull the latest release and restart.")) return;
      fleet.disabled = true; $("uMsg").textContent = "Sending…";
      const r = await jpost("api/update/fleet", {});
      fleet.disabled = false;
      $("uMsg").innerHTML = r.ok ? `<span class="msg-ok">${esc(r.message)}</span>` : `<span class="msg-err">${esc(r.message)}</span>`;
    });
  }
  btn.addEventListener("click", load);
  load();
}

async function wireSuppression() {
  const body = $("supprBody"); if (!body) return;
  const [al, mu] = await Promise.all([
    jget("api/allowlist").catch(() => ({entries: []})),
    jget("api/mutes").catch(() => ({mutes: []})),
  ]);
  const rows = [];
  (al.entries || []).forEach(ip => rows.push(
    `<div class="checkrow"><span class="tag">allowlist</span>
       <span class="cname mono">${esc(ip)}</span><div class="spacer" style="flex:1"></div>
       <button data-rmallow="${esc(ip)}">remove</button></div>`));
  (mu.mutes || []).forEach(m => rows.push(
    `<div class="checkrow"><span class="tag">mute</span>
       <span class="cname mono">${esc(m.rule)}</span>
       <span class="cmsg">${esc(m.field)}${m.value ? ": " + esc(m.value) : ""}</span>
       <div class="spacer" style="flex:1"></div>
       <button data-rmmute='${esc(JSON.stringify(m))}'>remove</button></div>`));
  body.innerHTML = rows.length ? rows.join("") : `<div class="empty">Nothing suppressed.</div>`;
  body.querySelectorAll("[data-rmallow]").forEach(el => el.addEventListener("click", async () => {
    await jpost("api/allowlist", {entry: el.dataset.rmallow, action: "remove"}); wireSuppression();
  }));
  body.querySelectorAll("[data-rmmute]").forEach(el => el.addEventListener("click", async () => {
    const m = JSON.parse(el.dataset.rmmute);
    await jpost("api/mute", {rule: m.rule, field: m.field, value: m.value, action: "remove"}); wireSuppression();
  }));
}

/* ---------- settings ---------- */
function setControl(f) {
  const ro = f.readonly ? "disabled" : "";
  const dk = `data-key="${esc(f.key)}" data-type="${esc(f.type)}"`;
  if (f.type === "bool")
    return `<label class="switch"><input type="checkbox" ${dk} ${f.value ? "checked" : ""} ${ro}><span></span></label>`;
  if (f.type === "select")
    return `<select ${dk} ${ro}>${(f.options || []).map(o =>
      `<option ${o === f.value ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>`;
  if (f.type === "secret")
    return `<div class="secretctl"><input type="password" ${dk} autocomplete="new-password"
       placeholder="${f.is_set ? "•••••• set — blank keeps it" : "not set"}" ${ro}>` +
       (f.is_set && !f.readonly ? `<button type="button" data-clearkey="${esc(f.key)}">clear</button>` : "") + `</div>`;
  if (f.type === "list") {
    const v = Array.isArray(f.value) ? f.value.join(", ") : (f.value || "");
    return `<input type="text" ${dk} value="${esc(v)}" ${ro}>`;
  }
  const it = (f.type === "int" || f.type === "float") ? "number" : "text";
  const step = f.type === "float" ? 'step="0.1"' : "";
  return `<input type="${it}" ${step} ${dk} value="${esc(f.value ?? "")}" ${ro}>`;
}
function fieldRow(f) {
  const badge = f.readonly ? `<span class="tag">yaml</span>`
    : (f.live === false ? `<span class="tag" title="needs a restart to take effect">restart</span>` : "");
  return `<div class="setrow"><div class="setlabel"><b>${esc(f.label)}</b> ${badge}` +
    (f.help ? `<div class="sethelp">${esc(f.help)}</div>` : "") +
    `</div><div class="setctl">${setControl(f)}</div></div>`;
}
VIEWS.settings = {
  title: "Settings",
  async render() {
    const d = await jget("api/settings");
    let html = "";
    if (!d.crypto_available)
      html += `<div class="card" style="margin-bottom:12px"><div class="msg-err">⚠ <b>cryptography</b> isn't installed — secret settings can't be stored encrypted. Run <span class="mono">pip install cryptography</span> and restart, or keep secrets in files.</div></div>`;
    html += `<div class="card" style="margin-bottom:12px"><div class="sethelp">
      Edits here layer over <span class="mono">secwatch.yaml</span> (env vars still win). Most apply
      immediately; a <span class="tag">restart</span> tag means the change is saved but needs a restart.
      Secrets are stored encrypted on the box.</div></div>`;
    html += `<div class="card" style="margin-bottom:12px" id="updCard">
      <div class="cardhead"><h2>Software updates</h2><div class="spacer"></div>
        <button id="uCheck">Check for updates</button></div>
      <div id="updBody"><div class="sethelp">Checking this node's version…</div></div></div>`;
    html += `<div class="card" style="margin-bottom:12px">
      <div class="cardhead"><h2>Alerts</h2><div class="spacer"></div>
        <button id="alertTest">Send test alert</button></div>
      <div class="sethelp">Fires a test notification to every configured target (Discord, ntfy,
        Gotify, Telegram, webhook). Configure targets under <span class="mono">alerting.targets</span>
        in secwatch.yaml — see the docs.</div>
      <div id="alertTestOut" style="margin-top:6px"></div></div>`;
    html += `<div class="card" style="margin-bottom:12px">
      <div class="cardhead"><h2>Fire drill</h2><div class="spacer"></div>
        <button id="fireDrill">Run fire drill</button></div>
      <div class="sethelp">Proves the pipeline works <b>right now</b>: injects a synthetic attack
        (TEST-NET <span class="mono">203.0.113.7</span>, never a real host) and walks the real
        detect → ban → enforce → restore chain. Adds and removes the test ban; your live ban list is
        left byte-for-byte unchanged.</div>
      <div id="fireDrillOut" style="margin-top:6px"></div></div>`;
    html += `<div class="card" style="margin-bottom:12px">
      <div class="cardhead"><h2>Suppression</h2></div>
      <div class="sethelp">Never-ban <b>allowlist</b> (IPs) and muted <b>alert</b> types — created from the Events / IP drill-down. Remove an entry to re-enable it.</div>
      <div id="supprBody" style="margin-top:6px"><div class="sethelp">loading…</div></div></div>`;
    for (const sec of d.sections) {
      html += `<div class="card" style="margin-bottom:12px"><h2>${esc(sec.title)}</h2>`;
      for (const f of sec.fields) html += fieldRow(f);
      html += `</div>`;
    }
    html += `<div class="card" id="saveBar" style="display:none">
      <div class="cardhead"><span id="saveMsg" class="rules"></span><div class="spacer"></div>
        <button id="revertBtn">Revert</button><button id="saveBtn">Save changes</button></div></div>`;
    $("view").innerHTML = html;
    wireUpdatePanel();
    wireSuppression();
    $("alertTest").addEventListener("click", async () => {
      $("alertTest").disabled = true; $("alertTestOut").textContent = "Sending…";
      const r = await jpost("api/alert/test", {});
      $("alertTest").disabled = false;
      if (r.message) { $("alertTestOut").innerHTML = `<span class="msg-err">${esc(r.message)}</span>`; return; }
      $("alertTestOut").innerHTML = (r.results || []).map(x =>
        `<div class="checkrow"><span class="cname">${esc(x.type)}</span>
          <span class="cmsg">${x.ok ? '<span class="msg-ok">✓ ' + esc(x.msg) + '</span>' : '<span class="msg-err">✗ ' + esc(x.msg) + '</span>'}</span></div>`).join("");
    });
    $("fireDrill").addEventListener("click", async () => {
      $("fireDrill").disabled = true; $("fireDrillOut").textContent = "Running drill…";
      const r = await jpost("api/selftest/firedrill", {});
      $("fireDrill").disabled = false;
      const head = `<div class="checkrow"><span class="cname">result</span><span class="cmsg">${
        r.ok ? '<span class="msg-ok">✓ GREEN — pipeline verified</span>'
             : '<span class="msg-err">✗ RED — see stages below</span>'} <span class="mono">${r.ms}ms · ${esc(r.actuator||"")}</span></span></div>`;
      $("fireDrillOut").innerHTML = head + (r.stages || []).map(s =>
        `<div class="checkrow"><span class="cname">${esc(s.stage)}</span>
          <span class="cmsg">${s.ok ? '<span class="msg-ok">✓ ' : '<span class="msg-err">✗ '}${esc(s.detail)}</span> <span class="mono">${s.ms}ms</span></span></div>`).join("");
    });

    const dirty = new Set();
    const show = () => { $("saveBar").style.display = "block"; };
    const onEdit = e => { if (e.target.dataset && e.target.dataset.key) { dirty.add(e.target.dataset.key); show(); } };
    $("view").addEventListener("input", onEdit);
    $("view").addEventListener("change", onEdit);
    $("view").addEventListener("click", e => {
      const k = e.target.dataset && e.target.dataset.clearkey;
      if (!k) return;
      const inp = $("view").querySelector(`input[data-key="${k}"]`);
      inp.dataset.clear = "1"; inp.value = ""; inp.placeholder = "(will clear on save)";
      dirty.add(k); show();
    });
    $("revertBtn").addEventListener("click", () => route());
    $("saveBtn").addEventListener("click", async () => {
      const updates = {};
      dirty.forEach(key => {
        const el = $("view").querySelector(`[data-key="${key}"]`);
        if (!el) return;
        const t = el.dataset.type;
        if (t === "bool") updates[key] = el.checked;
        else if (t === "secret") {
          if (el.dataset.clear === "1") updates[key] = "";
          else if (el.value) updates[key] = el.value;   // only send if typed
        } else updates[key] = el.value;                 // server coerces
      });
      if (!Object.keys(updates).length) { $("saveBar").style.display = "none"; return; }
      $("saveBtn").disabled = true;
      const res = await jpost("api/settings", {updates});
      $("saveBtn").disabled = false;
      $("saveMsg").textContent = res.message || (res.ok ? "Saved." : "Failed.");
      $("saveMsg").className = res.ok ? "msg-ok" : "msg-err";
      if (res.ok) { dirty.clear(); setTimeout(() => { if (current.name === "settings") route(); }, 1400); }
    });
  },
};

/* ---------- boot ---------- */
(async function boot() {
  let saved = null;
  try { saved = localStorage.getItem(THEME_KEY); } catch (e) {}
  applyTheme(saved || "ops");
  try {
    CFG = await jget("api/uiconfig");
    CFG.mut = CFG.mut_header ? {[CFG.mut_header]: "1"} : {};
    if (!CFG.llm) $("navAnalysis").style.display = "none";
    if (CFG.cluster) $("navCluster").style.display = "";
    if (CFG.update_available) $("updNote").textContent = "· update available";
  } catch (e) { CFG.mut = {}; }
  await route();
  scheduleRefresh();
})();

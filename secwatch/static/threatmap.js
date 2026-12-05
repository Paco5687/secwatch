/* secwatch threat map — a canvas world map with arcs from each attacking source
   to home. No dependencies, no build step, no inline script (strict-CSP safe).
   Country outlines: static/world.json (Natural Earth 1:110m, public domain). */
"use strict";

const TM_SERVICES = {
  20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 69: "TFTP",
  80: "HTTP", 81: "HTTP-alt", 88: "Kerberos", 110: "POP3", 111: "RPC", 123: "NTP",
  135: "MS-RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
  389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE", 502: "Modbus",
  587: "SMTP", 623: "IPMI", 636: "LDAPS", 873: "rsync", 993: "IMAPS", 995: "POP3S",
  1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1434: "MSSQL", 1521: "Oracle",
  1723: "PPTP", 1883: "MQTT", 1900: "SSDP", 2049: "NFS", 2121: "FTP-alt", 2222: "SSH-alt",
  2323: "Telnet-alt", 2375: "Docker", 2376: "Docker", 3128: "Proxy", 3306: "MySQL",
  3389: "RDP", 3478: "STUN", 4443: "HTTPS-alt", 4500: "IPsec", 5000: "UPnP",
  5060: "SIP", 5061: "SIP-TLS", 5222: "XMPP", 5353: "mDNS", 5432: "PostgreSQL",
  5555: "ADB", 5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6379: "Redis",
  6443: "Kubernetes", 7547: "TR-069", 8000: "HTTP-alt", 8080: "HTTP-alt",
  8081: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt", 9000: "HTTP-alt",
  9090: "HTTP-alt", 9200: "Elasticsearch", 10000: "Webmin", 11211: "Memcached",
  27017: "MongoDB", 37215: "Huawei-RCE", 51820: "WireGuard", 52869: "UPnP-RCE",
};
const tmService = port => TM_SERVICES[port] || "";
// Country-code badge (safe HTML). Not flag emoji: Windows renders those as two
// bare letters anyway, and headless/minimal Linux shows empty boxes.
const tmFlag = cc => (cc && /^[A-Za-z]{2}$/.test(cc))
  ? `<span class="cc">${cc.toUpperCase()}</span>` : "";

let TM_WORLD = null;
function tmLoadWorld() {
  if (!TM_WORLD) {
    TM_WORLD = fetch("static/world.json")
      .then(r => { if (!r.ok) throw new Error(r.status); return r.json(); })
      .catch(e => { TM_WORLD = null; throw e; });
  }
  return TM_WORLD;
}

// Miller cylindrical: Mercator's look without its polar blow-up. Cropped to the
// latitudes anyone attacks from (Antarctica isn't in world.json either).
const TM_LAT_MAX = 83.5, TM_LAT_MIN = -57;
const tmMiller = lat => 1.25 * Math.log(Math.tan(Math.PI / 4 + 0.4 * lat * Math.PI / 180));
const TM_Y_TOP = tmMiller(TM_LAT_MAX), TM_Y_BOT = tmMiller(TM_LAT_MIN);
const TM_REPLAY_SECS = 60;     // the last 15 minutes, replayed in a minute

class ThreatMap {
  constructor(host, opts) {
    this.host = host;
    this.opts = opts || {};
    host.classList.add("tmap");
    host.innerHTML = `<canvas class="tm-base"></canvas><canvas class="tm-fx"></canvas>`;
    this.base = host.querySelector(".tm-base");
    this.fx = host.querySelector(".tm-fx");
    this.pts = []; this.shots = []; this.rings = []; this.replay = [];
    this.hot = {}; this.homeXY = null; this.selected = null; this.paths = null;
    this.t0 = performance.now(); this.lastSpawn = 0; this.prevCycle = -1;
    this.alive = true;
    this.ro = new ResizeObserver(() => this.resize());
    this.ro.observe(host);
    this.themeObs = new MutationObserver(() => { this.readTheme(); this.drawBase(); });
    this.themeObs.observe(document.documentElement, {attributes: true, attributeFilter: ["data-theme"]});
    this.fx.addEventListener("mousemove", e => this.onMove(e));
    this.fx.addEventListener("mouseleave", () => this.tip(null));
    this.fx.addEventListener("click", e => this.onClick(e));
    this.readTheme();
    tmLoadWorld().then(w => { this.world = w; this.paths = null; this.drawBase(); }).catch(() => {});
    this.frame = this.frame.bind(this);
    requestAnimationFrame(this.frame);
  }

  destroy() {
    this.alive = false;
    this.ro.disconnect();
    this.themeObs.disconnect();
    this.tip(null);
  }

  readTheme() {
    const cs = getComputedStyle(document.documentElement);
    const v = n => cs.getPropertyValue(n).trim();
    this.c = {sea: v("--map-sea"), sea2: v("--map-sea2"), land: v("--map-land"),
              border: v("--map-border"), hot: v("--map-hot"), grid: v("--map-grid"),
              block: v("--crit"), ids: v("--serious"), edge: v("--series2"),
              home: v("--accent"), ink: v("--ink")};
  }

  color(kind) { return this.c[kind] || this.c.block; }

  resize() {
    const r = this.host.getBoundingClientRect();
    if (r.width < 10 || r.height < 10) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.W = r.width; this.H = r.height; this.dpr = dpr;
    for (const c of [this.base, this.fx]) {
      c.width = Math.round(this.W * dpr); c.height = Math.round(this.H * dpr);
    }
    const spanX = 2 * Math.PI, spanY = TM_Y_TOP - TM_Y_BOT, pad = 6;
    this.k = Math.min((this.W - 2 * pad) / spanX, (this.H - 2 * pad) / spanY);
    this.ox = (this.W - this.k * spanX) / 2;
    this.oy = (this.H - this.k * spanY) / 2;
    this.paths = null;
    this.projectAll();
    this.drawBase();
  }

  proj(lon, lat) {
    lat = Math.max(TM_LAT_MIN, Math.min(TM_LAT_MAX, lat));
    return [this.ox + (lon + 180) * Math.PI / 180 * this.k,
            this.oy + (TM_Y_TOP - tmMiller(lat)) * this.k];
  }

  // Quadratic arc to home, bowed toward the top of the map.
  arc(x, y) {
    if (!this.homeXY) return null;
    const [hx, hy] = this.homeXY;
    const dx = hx - x, dy = hy - y, d = Math.hypot(dx, dy);
    if (d < 3) return null;
    let nx = -dy / d, ny = dx / d;
    if (ny > 0) { nx = -nx; ny = -ny; }
    const lift = Math.min(d * 0.3, this.H * 0.32);
    return [(x + hx) / 2 + nx * lift, (y + hy) / 2 + ny * lift];
  }

  setData(d) {
    this.data = d;
    const countries = d.countries || [];
    const maxC = Math.max(1, ...countries.map(c => c.hits));
    this.hot = {};
    for (const c of countries) if (c.cc) this.hot[c.cc] = Math.log1p(c.hits) / Math.log1p(maxC);
    this.home = d.home && d.home.lat != null ? d.home : null;
    this.pts = (d.ips || []).filter(p => p.lat != null && p.lon != null).map(p => ({
      ...p, kind: p.ids ? "ids" : p.block ? "block" : "edge"}));
    this.maxTotal = Math.max(1, ...this.pts.map(p => p.total));
    if (this.selected) this.selected = this.pts.find(p => p.ip === this.selected.ip) || null;
    this.replay = (d.replay || []).map(e => ({...e}));
    this.prevCycle = -1;
    this.shots = [];
    this.projectAll();
    this.drawBase();
  }

  projectAll() {
    if (!this.k) return;
    this.homeXY = this.home ? this.proj(this.home.lon, this.home.lat) : null;
    const lm = Math.log1p(this.maxTotal || 1);
    for (const p of this.pts) {
      [p.x, p.y] = this.proj(p.lon, p.lat);
      p.w = Math.log1p(p.total) / lm;
      p.ctrl = this.arc(p.x, p.y);
    }
    for (const e of this.replay) {
      [e.x, e.y] = this.proj(e.lon, e.lat);
      e.ctrl = this.arc(e.x, e.y);
    }
  }

  buildPaths() {
    if (!this.world || !this.k) return;
    const s = this.world.scale || 10;
    this.paths = this.world.countries.map(c => {
      const p = new Path2D();
      for (const r of c.r) {
        for (let i = 0; i < r.length; i += 2) {
          const [x, y] = this.proj(r[i] / s, r[i + 1] / s);
          if (i) p.lineTo(x, y); else p.moveTo(x, y);
        }
        p.closePath();
      }
      return {cc: c.c, path: p};
    });
  }

  drawBase() {
    if (!this.W) return;
    const g = this.base.getContext("2d");
    g.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    const W = this.W, H = this.H;
    const sea = g.createRadialGradient(W / 2, H * 0.45, 0, W / 2, H * 0.45, Math.max(W, H) * 0.75);
    sea.addColorStop(0, this.c.sea2 || this.c.sea);
    sea.addColorStop(1, this.c.sea);
    g.fillStyle = sea;
    g.fillRect(0, 0, W, H);
    g.strokeStyle = this.c.grid; g.lineWidth = 1;
    g.beginPath();
    for (let lon = -180; lon <= 180; lon += 20) {
      const [x0, y0] = this.proj(lon, TM_LAT_MIN), [x1, y1] = this.proj(lon, TM_LAT_MAX);
      g.moveTo(x0, y0); g.lineTo(x1, y1);
    }
    for (let lat = -40; lat <= 80; lat += 20) {
      const [x0, y0] = this.proj(-180, lat), [x1, y1] = this.proj(180, lat);
      g.moveTo(x0, y0); g.lineTo(x1, y1);
    }
    g.stroke();
    if (!this.world) return;
    if (!this.paths) this.buildPaths();
    g.lineJoin = "round";
    for (const c of this.paths) {
      g.fillStyle = this.c.land;
      g.fill(c.path, "evenodd");
      const h = this.hot[c.cc];
      if (h) {
        g.globalAlpha = 0.16 + 0.78 * h * h;
        g.fillStyle = this.c.hot;
        g.fill(c.path, "evenodd");
        g.globalAlpha = 1;
      }
      g.strokeStyle = this.c.border; g.lineWidth = 0.7;
      g.stroke(c.path);
    }
  }

  // ---- animation ---------------------------------------------------------
  bez(s, t) {   // point on the arc of shot source s at t ∈ [0,1]
    const [hx, hy] = this.homeXY, [cx, cy] = s.ctrl, u = 1 - t;
    return [u * u * s.x + 2 * u * t * cx + t * t * hx, u * u * s.y + 2 * u * t * cy + t * t * hy];
  }

  fire(src, kind, now) {
    if (!src.ctrl || this.shots.length > 160) return;
    this.shots.push({src, kind, born: now, dur: 1.3 + Math.random() * 0.7});
  }

  spawn(now) {
    if (!this.homeXY) return;
    const live = this.data && this.data.window === "live";
    if (live && this.replay.length) {
      const span = this.data.span || 900, start = this.data.now - span;
      const cycle = now % (TM_REPLAY_SECS + 3);
      if (cycle < this.prevCycle) this.prevCycle = -1;          // looped
      for (const e of this.replay) {
        const at = (e.ts - start) / span * TM_REPLAY_SECS;
        if (at > this.prevCycle && at <= cycle) this.fire(e, e.kind, now);
      }
      this.prevCycle = cycle;
      this.replayAt = Math.min(1, cycle / TM_REPLAY_SECS);
      return;
    }
    // ambient: busier sources fire more often
    if (!this.pts.length || now - this.lastSpawn < 0.22) return;
    this.lastSpawn = now;
    let r = Math.random() * this.pts.reduce((a, p) => a + 0.15 + p.w, 0);
    for (const p of this.pts) {
      r -= 0.15 + p.w;
      if (r <= 0) { this.fire(p, p.kind, now); break; }
    }
  }

  frame(ts) {
    if (!this.alive) return;
    if (!this.host.isConnected) { this.destroy(); return; }
    requestAnimationFrame(this.frame);
    if (document.hidden || !this.W) return;
    const now = (ts - this.t0) / 1000;
    const g = this.fx.getContext("2d");
    g.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    g.clearRect(0, 0, this.W, this.H);
    const live = this.data && this.data.window === "live";
    const H = this.homeXY;
    g.lineCap = "round";

    // standing arcs
    if (H) {
      for (const p of this.pts) {
        if (!p.ctrl) continue;
        g.globalAlpha = live ? 0.08 + 0.14 * p.w : 0.14 + 0.4 * p.w;
        g.strokeStyle = this.color(p.kind);
        g.lineWidth = 0.6 + 1.3 * p.w;
        g.beginPath(); g.moveTo(p.x, p.y); g.quadraticCurveTo(p.ctrl[0], p.ctrl[1], H[0], H[1]);
        g.stroke();
      }
    }
    // sources
    g.globalAlpha = 1;
    for (const p of this.pts) {
      const col = this.color(p.kind);
      g.shadowColor = col; g.shadowBlur = 8 + 8 * p.w;
      g.fillStyle = col;
      g.beginPath(); g.arc(p.x, p.y, 1.8 + 3 * p.w, 0, Math.PI * 2); g.fill();
    }
    g.shadowBlur = 0;

    // projectiles
    this.spawn(now);
    const keep = [];
    for (const s of this.shots) {
      const t = (now - s.born) / s.dur;
      if (t >= 1) { this.rings.push({born: now, kind: s.kind}); continue; }
      keep.push(s);
      const col = this.color(s.kind);
      const t0 = Math.max(0, t - 0.2);
      g.strokeStyle = col; g.shadowColor = col; g.shadowBlur = 12; g.lineWidth = 2;
      g.beginPath();
      for (let i = 0; i <= 8; i++) {
        const [x, y] = this.bez(s.src, t0 + (t - t0) * i / 8);
        g.globalAlpha = 0.25 + 0.75 * i / 8;
        if (i) g.lineTo(x, y); else g.moveTo(x, y);
      }
      g.globalAlpha = 0.9; g.stroke();
      const [hx, hy] = this.bez(s.src, t);
      g.globalAlpha = 1; g.fillStyle = col;
      g.beginPath(); g.arc(hx, hy, 2.4, 0, Math.PI * 2); g.fill();
    }
    this.shots = keep;
    g.shadowBlur = 0;

    // home: steady pulse + an impact ring per hit
    if (H) {
      const ph = (now % 2.4) / 2.4;
      g.strokeStyle = this.c.home; g.lineWidth = 1.5;
      g.globalAlpha = 1 - ph;
      g.beginPath(); g.arc(H[0], H[1], 5 + 20 * ph, 0, Math.PI * 2); g.stroke();
      this.rings = this.rings.filter(r => now - r.born < 0.9);
      for (const r of this.rings) {
        const q = (now - r.born) / 0.9;
        g.strokeStyle = this.color(r.kind); g.globalAlpha = 0.8 * (1 - q);
        g.beginPath(); g.arc(H[0], H[1], 4 + 16 * q, 0, Math.PI * 2); g.stroke();
      }
      g.globalAlpha = 1;
      g.fillStyle = this.c.home; g.shadowColor = this.c.home; g.shadowBlur = 14;
      g.beginPath(); g.arc(H[0], H[1], 4.2, 0, Math.PI * 2); g.fill();
      g.shadowBlur = 0;
    }
    // selection
    if (this.selected && this.selected.x != null) {
      const s = this.selected;
      g.strokeStyle = this.c.ink; g.globalAlpha = 0.9; g.lineWidth = 1.5;
      g.beginPath(); g.arc(s.x, s.y, 7 + 3 * s.w + Math.sin(now * 4) * 1.5, 0, Math.PI * 2); g.stroke();
      g.globalAlpha = 1;
    }
    if (live && this.opts.onReplay && this.replay.length) this.opts.onReplay(this.replayAt || 0);
  }

  // ---- interaction ---------------------------------------------------------
  pick(e) {
    const r = this.fx.getBoundingClientRect();
    const x = e.clientX - r.left, y = e.clientY - r.top;
    let best = null, bd = 12 * 12;
    for (const p of this.pts) {           // sorted busiest first: ties go to the busier source
      const d = (p.x - x) ** 2 + (p.y - y) ** 2;
      if (d < bd) { bd = d; best = p; }
    }
    return best;
  }

  onMove(e) {
    const p = this.pick(e);
    this.fx.style.cursor = p ? "pointer" : "default";
    this.tip(p, e);
  }

  onClick(e) {
    this.selected = this.pick(e);
    if (this.opts.onSelect) this.opts.onSelect(this.selected);
  }

  select(ip) {
    this.selected = this.pts.find(p => p.ip === ip) || null;
    return this.selected;
  }

  tip(p, e) {
    const tip = document.getElementById("tooltip");
    if (!tip) return;
    if (!p) { tip.style.display = "none"; return; }
    const place = [p.city, p.country].filter(Boolean).join(", ") || "unknown location";
    tip.style.display = "block";
    tip.style.left = Math.min(e.clientX + 14, window.innerWidth - 260) + "px";
    tip.style.top = (e.clientY - 48) + "px";
    tip.innerHTML = `<div class="t">${tmFlag(p.cc)} ${esc(place)}</div>` +
      `<b>${esc(p.ip)}</b> · ${p.total.toLocaleString()} hit${p.total === 1 ? "" : "s"}`;
  }
}

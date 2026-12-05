"""Threat map data — who is knocking, from where, how hard, and on which doors.

Two sources, one picture:
  * the perimeter firewall's feed (fwlog.py): WAN blocks + IDS alerts;
  * secwatch's own edge detections (probes, scans, floods at the reverse proxy).
Both are filtered to public sources that aren't you: trusted nets, the
never-ban allowlist, `threat_map.hide_nets`, Cloudflare's edges and your own
WAN address are never drawn. Everything here is a read; build() never writes.

The threat level is FIXED RULES, not a model, so it means the same thing every
day and can be explained in one line (the reasons are returned with it).
"""
import ipaddress
import time

from . import allowlist, config, detect, fwlog, geoip

WINDOWS = {"live": 900, "1h": 3600, "24h": 86400}
MAX_IPS = 400          # most active sources returned (map points + table)
MAX_GEO = 5000         # sources geolocated for the per-country roll-up
MAX_REPLAY = 600       # live-mode projectiles
MAX_FEED = 40

# Fixed-rule surge thresholds, in distinct blocked sources per hour, not packets.
# One chatty host can multiply the packet count without adding an attacker: a VPN
# relay retrying after a state reset, or a single port scanner. A real wave
# arrives from many new addresses. A surge is relative to this host's own 24h
# average, so a busy WAN isn't permanently "MEDIUM", with a floor so a quiet one
# doesn't flip on a handful of sources.
SURGE_MEDIUM = (2.0, 100)
SURGE_HIGH = (4.0, 250)
BASELINE_MIN_HOURS = 3   # surge rules stay off until the feed has this much history


def _nets(specs):
    out = []
    for s in specs:
        try:
            out.append(ipaddress.ip_network(str(s), strict=False))
        except ValueError:
            continue
    return out


class _Hider:
    """Memoised 'is this a source we must not draw?'."""

    def __init__(self, own_ips):
        self.own = set(own_ips)
        self.allow = allowlist.load()
        self.nets = _nets(config.MAP_HIDE_NETS) + _nets(config.BAN_EXEMPT_NETS)
        self.memo = {}

    def __call__(self, ip):
        hit = self.memo.get(ip)
        if hit is None:
            hit = self._decide(ip)
            self.memo[ip] = hit
        return hit

    def _decide(self, ip):
        if not ip or ip in self.own or not fwlog.is_public(ip):
            return True
        if detect.is_trusted(ip) or allowlist.matches(ip, self.allow):
            return True
        addr = ipaddress.ip_address(ip)
        return any(addr in n for n in self.nets)


def home(conn, since):
    """(home dict, set of own WAN addresses). Configured location wins; else the
    location of the WAN address the firewall reports blocks against."""
    wan = []
    for r in conn.execute(
            "SELECT dst, SUM(count) n FROM fw_events WHERE kind = 'block' AND ts >= ? "
            "GROUP BY dst ORDER BY n DESC LIMIT 5", (since,)):
        if r["dst"] and fwlog.is_public(r["dst"]):
            wan.append(r["dst"])
    label = config.MAP_HOME_LABEL
    try:
        if config.MAP_HOME_LAT is not None and config.MAP_HOME_LON is not None:
            return ({"lat": float(config.MAP_HOME_LAT), "lon": float(config.MAP_HOME_LON),
                     "label": label, "source": "config"}, set(wan))
    except (TypeError, ValueError):
        pass
    for ip in wan:
        g = geoip.lookup(ip)
        if "lat" in g:
            return ({"lat": g["lat"], "lon": g["lon"], "label": label, "source": "wan",
                     "city": g.get("city", ""), "cc": g.get("cc", "")}, set(wan))
    return {"source": "none", "label": label}, set(wan)


def _geo_brief(ip):
    g = geoip.lookup(ip)
    return {k: g[k] for k in ("cc", "country", "city", "region", "lat", "lon", "radius",
                               "org", "asn") if k in g and g[k] not in ("", None)}


def _top(d, n):
    return sorted(d.items(), key=lambda kv: -kv[1])[:n]


def threat_level(t):
    """LOW / MEDIUM / HIGH from fixed rules over the last hour, with reasons."""
    level, reasons = 0, []
    base = t.get("block_srcs_hourly_avg")
    s1 = t.get("block_srcs_1h", 0)

    def surge(rule):
        if base is None:                 # no baseline yet: a rate means nothing
            return False
        mult, floor = rule
        return s1 >= max(floor, mult * base)

    def surge_reason():
        return (f"{s1:,} addresses blocked in the last hour"
                + (f" — {s1 / base:.1f}× the usual number" if base else ""))

    if t.get("ids_p1_1h"):
        level = 2
        reasons.append(f"{t['ids_p1_1h']} priority-1 IDS alert"
                       f"{'s' if t['ids_p1_1h'] != 1 else ''} from the internet in the last hour")
    if surge(SURGE_HIGH):
        level = 2
        reasons.append(surge_reason())
    elif surge(SURGE_MEDIUM):
        level = max(level, 1)
        reasons.append(surge_reason())
    # IDS alerts follow the sensor's own priority scale: 1 = HIGH, 2 = MEDIUM,
    # 3+ = informational (protocol oddities, "Not Suspicious Traffic"). Those still
    # show on the map but don't move the level, or a well-behaved scanner would
    # hold the house at MEDIUM all day.
    if t.get("ids_p2_1h"):
        level = max(level, 1)
        n = t["ids_p2_1h"]
        reasons.append(f"{n} priority-2 IDS alert{'s' if n != 1 else ''} in the last hour")
    if t.get("edge_unhandled_1h"):
        level = max(level, 1)
        n = t["edge_unhandled_1h"]
        reasons.append(f"{n} high-severity edge detection{'s' if n != 1 else ''} "
                       f"in the last hour from sources that are not banned")
    if not reasons:
        low = t.get("ids_1h", 0) - t.get("ids_p1_1h", 0) - t.get("ids_p2_1h", 0)
        reasons.append("Background scanning only — all of it blocked." if low <= 0 else
                       f"Background scanning only, plus {low} low-priority IDS "
                       f"alert{'s' if low != 1 else ''} that need no action.")
    return {"level": ("low", "medium", "high")[level], "reasons": reasons}


def build(conn, window="24h", is_edge_rule=lambda r: True, now=None):
    now = now or time.time()
    span = WINDOWS.get(window, WINDOWS["24h"])
    since, hour, day = now - span, now - 3600, now - 86400
    home_info, own = home(conn, day)
    hidden = _Hider(own)
    quiet = config.ALERT_QUIET_RULES

    # ---- KPI totals (independent of the selected window) -------------------
    t = {"blocks_1h": 0, "blocks_24h": 0, "ids_1h": 0, "ids_24h": 0, "ids_p1_1h": 0,
         "ids_p2_1h": 0, "edge_1h": 0, "edge_24h": 0, "edge_unhandled_1h": 0}
    ips_1h, block_srcs_1h = set(), set()
    # Every IDS figure counts hits (a coalesced row carries `count`), so they can
    # be compared with each other. An alert without a priority counts as 2:
    # unknown shouldn't quietly read as harmless.
    for r in conn.execute(
            "SELECT src, kind, SUM(count) n24, "
            "  SUM(CASE WHEN ts >= ? THEN count ELSE 0 END) n1, "
            "  SUM(CASE WHEN ts >= ? AND priority = 1 THEN count ELSE 0 END) p1, "
            "  SUM(CASE WHEN ts >= ? AND (priority = 2 OR priority IS NULL "
            "                             OR priority < 1) THEN count ELSE 0 END) p2 "
            "FROM fw_events WHERE ts >= ? GROUP BY src, kind", (hour, hour, hour, day)):
        if hidden(r["src"]):
            continue
        k = "blocks" if r["kind"] == "block" else "ids"
        t[f"{k}_24h"] += r["n24"]
        t[f"{k}_1h"] += r["n1"]
        if r["kind"] == "ids":
            t["ids_p1_1h"] += r["p1"] or 0
            t["ids_p2_1h"] += r["p2"] or 0
        if r["n1"]:
            ips_1h.add(r["src"])
            if r["kind"] == "block":
                block_srcs_1h.add(r["src"])
    banned ={r["ip"] for r in conn.execute("SELECT ip FROM bans WHERE expires > ?", (now,))}
    for r in conn.execute(
            "SELECT ip, rule, severity, COUNT(*) n24, "
            "  SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) n1 "
            "FROM events WHERE ts >= ? AND severity != 'info' GROUP BY ip, rule, severity",
            (hour, day)):
        if not is_edge_rule(r["rule"]) or hidden(r["ip"]):
            continue
        t["edge_24h"] += r["n24"]
        t["edge_1h"] += r["n1"]
        if r["n1"]:
            ips_1h.add(r["ip"])
            if (r["severity"] == "high" and r["ip"] not in banned
                    and r["rule"] not in quiet):
                t["edge_unhandled_1h"] += r["n1"]
    t["ips_1h"] = len(ips_1h)
    t["block_srcs_1h"] = len(block_srcs_1h)
    # Baselines = averages per hour before the last hour, over the history we
    # actually have. A feed connected 20 minutes ago has no baseline, and judging
    # an ordinary WAN against zero would call every first day a surge.
    first = conn.execute("SELECT MIN(ts) m FROM fw_events WHERE ts >= ?", (day,)).fetchone()["m"]
    hist_h = (hour - first) / 3600 if first else 0
    learned = hist_h >= BASELINE_MIN_HOURS
    prev = t["blocks_24h"] - t["blocks_1h"]
    t["baseline_hours"] = round(max(0.0, hist_h), 1)
    t["blocks_hourly_avg"] = round(prev / hist_h, 1) if learned else None
    # Distinct sources per hour-long slice, counted back from the last hour so
    # each slice lines up with the sliding "last hour" it is compared against.
    srcs = 0
    if learned:
        for r in conn.execute(
                "SELECT src FROM fw_events WHERE kind = 'block' AND ts >= ? AND ts < ? "
                "GROUP BY src, CAST((? - ts) / 3600 AS INTEGER)", (day, hour, hour)):
            if not hidden(r["src"]):
                srcs += 1
    t["block_srcs_hourly_avg"] = round(srcs / hist_h, 1) if learned else None

    # ---- per-source roll-up for the selected window -------------------------
    per = {}

    def slot(ip):
        s = per.get(ip)
        if s is None:
            s = per[ip] = {"block": 0, "ids": 0, "edge": 0, "last": 0.0,
                           "ports": {}, "sigs": {}, "rules": {}}
        return s

    ports = {}
    for r in conn.execute(
            "SELECT src, kind, dport, proto, sig, SUM(count) n, MAX(ts) last "
            "FROM fw_events WHERE ts >= ? GROUP BY src, kind, dport, proto, sig", (since,)):
        if hidden(r["src"]):
            continue
        s = slot(r["src"])
        s["block" if r["kind"] == "block" else "ids"] += r["n"]
        s["last"] = max(s["last"], r["last"])
        if r["dport"] is not None:
            pk = (r["dport"], r["proto"] or "")
            s["ports"][pk] = s["ports"].get(pk, 0) + r["n"]
            ports[pk] = ports.get(pk, 0) + r["n"]
        if r["sig"]:
            s["sigs"][r["sig"]] = s["sigs"].get(r["sig"], 0) + r["n"]
    for r in conn.execute(
            "SELECT ip, rule, COUNT(*) n, MAX(ts) last FROM events "
            "WHERE ts >= ? AND severity != 'info' GROUP BY ip, rule", (since,)):
        if not is_edge_rule(r["rule"]) or hidden(r["ip"]):
            continue
        s = slot(r["ip"])
        s["edge"] += r["n"]
        s["last"] = max(s["last"], r["last"])
        s["rules"][r["rule"]] = s["rules"].get(r["rule"], 0) + r["n"]

    ranked = sorted(per.items(), key=lambda kv: -(kv[1]["block"] + kv[1]["ids"] + kv[1]["edge"]))
    countries = {}
    for ip, s in ranked[:MAX_GEO]:
        g = geoip.lookup(ip)
        cc = g.get("cc") or "??"
        c = countries.setdefault(cc, {"cc": cc if cc != "??" else "",
                                      "country": g.get("country") or "Unknown",
                                      "hits": 0, "ips": 0})
        c["hits"] += s["block"] + s["ids"] + s["edge"]
        c["ips"] += 1
    ips = []
    for ip, s in ranked[:MAX_IPS]:
        row = {"ip": ip, "block": s["block"], "ids": s["ids"], "edge": s["edge"],
               "total": s["block"] + s["ids"] + s["edge"], "last": s["last"],
               "ports": [[p, proto, n] for (p, proto), n in _top(s["ports"], 5)],
               "sigs": [[sig, n] for sig, n in _top(s["sigs"], 3)],
               "rules": [[rule, n] for rule, n in _top(s["rules"], 3)]}
        row.update(_geo_brief(ip))
        ips.append(row)

    # ---- recent feed (+ the live replay) ------------------------------------
    recent = []
    for r in conn.execute(
            "SELECT ts, kind, src, dport, proto, sig, count FROM fw_events "
            "WHERE ts >= ? ORDER BY ts DESC LIMIT ?", (max(since, day), MAX_REPLAY)):
        if not hidden(r["src"]):
            recent.append({"ts": r["ts"], "kind": r["kind"], "ip": r["src"],
                           "dport": r["dport"], "proto": r["proto"], "sig": r["sig"],
                           "count": r["count"]})
    for r in conn.execute(
            "SELECT ts, ip, rule, severity FROM events WHERE ts >= ? AND severity != 'info' "
            "ORDER BY ts DESC LIMIT ?", (max(since, day), MAX_REPLAY)):
        if is_edge_rule(r["rule"]) and not hidden(r["ip"]):
            recent.append({"ts": r["ts"], "kind": "edge", "ip": r["ip"], "rule": r["rule"],
                           "severity": r["severity"], "count": 1})
    recent.sort(key=lambda e: -e["ts"])
    feed = []
    for e in recent[:MAX_FEED]:
        g = geoip.lookup(e["ip"])
        feed.append(dict(e, cc=g.get("cc", ""), country=g.get("country", "")))
    replay = []
    if window == "live":
        for e in recent[:MAX_REPLAY]:
            g = geoip.lookup(e["ip"])
            if "lat" in g:
                replay.append({"ts": e["ts"], "kind": e["kind"], "ip": e["ip"],
                               "lat": g["lat"], "lon": g["lon"], "count": e.get("count", 1)})
        replay.reverse()                    # oldest first, as it happened

    return {
        "window": window, "span": span, "now": now, "home": home_info,
        "totals": t, "threat": threat_level(t),
        "ips": ips, "ip_count": len(per),
        "countries": sorted(countries.values(), key=lambda c: -c["hits"]),
        "ports": [{"port": p, "proto": proto, "hits": n} for (p, proto), n in _top(ports, 12)],
        "feed": feed, "replay": replay,
        "firewall": dict(fwlog.stats(), last_event=conn.execute(
            "SELECT MAX(ts) m FROM fw_events").fetchone()["m"],
            silence=fwlog.silence_status(conn, now)),
        "geo": geoip.status(),
    }


def ip_detail(conn, ip, now=None):
    """Firewall/IDS history + location for one address (the dossier drawer)."""
    now = now or time.time()
    day = now - 86400
    out = {"geo": _geo_brief(ip), "blocks_24h": 0, "ids_24h": 0, "ports": [], "sigs": []}
    ports, sigs = {}, {}
    for r in conn.execute(
            "SELECT kind, dport, proto, sig, SUM(count) n FROM fw_events "
            "WHERE src = ? AND ts >= ? GROUP BY kind, dport, proto, sig", (ip, day)):
        out["blocks_24h" if r["kind"] == "block" else "ids_24h"] += r["n"]
        if r["dport"] is not None:
            k = (r["dport"], r["proto"] or "")
            ports[k] = ports.get(k, 0) + r["n"]
        if r["sig"]:
            sigs[r["sig"]] = sigs.get(r["sig"], 0) + r["n"]
    out["ports"] = [[p, proto, n] for (p, proto), n in _top(ports, 8)]
    out["sigs"] = [[s, n] for s, n in _top(sigs, 5)]
    return out

"""Firewall + IDS feed — what your perimeter firewall blocked, straight from its
syslog.

pfSense (and OPNsense, same `filterlog` format) can send its logs to a remote
syslog server. Point it at secwatch and every WAN block — plus every Snort or
Suricata alert, when the IDS is set to log to syslog — lands in the `fw_events`
table and on the dashboard's threat map.

This feed is OBSERVATION ONLY, by design:
  * Everything in it was already blocked by the firewall; there is nothing for
    secwatch to do about it.
  * Syslog is unauthenticated UDP. Anyone who can spoof the firewall's source
    address on your LAN can inject lines. So nothing here bans, alerts, or
    feeds the detection engine — the worst a forged line can do is draw a dot on
    the map. Keep it that way: a feed that could ban would let a spoofed packet
    ban your own users.
    The one warning it raises is about the feed itself: when the steady stream
    of blocks stops (silence_status), which a forged line can only delay.
Only datagrams from `firewall_log.allowed_senders` are read; the listener binds
to `firewall_log.listen` (loopback by default, so turning it on without choosing
an interface exposes nothing).

Under systemd, a `.socket` unit can hold the port instead (held_socket). It then
stays bound while secwatch restarts. That matters: if a log line arrives while
nothing is listening, pfSense's syslogd gets "port unreachable" and stops
sending to this destination until it is restarted.
"""
import asyncio
import ipaddress
import logging
import os
import re
import socket
import time

from . import config

log = logging.getLogger("secwatch.fwlog")

MAX_DATAGRAM = 8192
FLUSH_SECS = 5
MAX_PENDING = 5000

# <PRI>1 TIMESTAMP HOST APP PROCID MSGID [SD|-] MSG          (RFC 5424)
_RFC5424 = re.compile(
    r"^<\d{1,3}>1 \S+ (?P<host>\S+) (?P<app>\S+) \S+ \S+ (?:-|(?:\[.*?\])+) ?(?P<msg>.*)$", re.S)
# <PRI>Mmm dd hh:mm:ss [HOST ]TAG[PID]: MSG                  (RFC 3164 / "BSD")
_RFC3164 = re.compile(
    r"^<\d{1,3}>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (?:(?P<host>\S+) )?"
    r"(?P<app>[\w./-]+?)(?:\[\d+\])?: ?(?P<msg>.*)$", re.S)
_SID = re.compile(r"\[(\d+):(\d+):(\d+)\]")
_FLOW = re.compile(r"\{(?P<proto>[A-Za-z0-9-]+)\}\s*(?P<src>\S+)\s*->\s*(?P<dst>\S+)\s*$")
_CLASS = re.compile(r"\[Classification:\s*([^\]]*)\]")
_PRIO = re.compile(r"\[Priority:\s*(\d+)\]")
_SIG_END = re.compile(r"\s*\[(?:\*\*|Classification:|Priority:)")

IDS_PROGRAMS = ("snort", "suricata")


def _ip(s):
    try:
        return str(ipaddress.ip_address(s.strip().strip("[]")))
    except ValueError:
        return None


def _port(s):
    try:
        p = int(s)
    except (TypeError, ValueError):
        return None
    return p if 0 <= p <= 65535 else None


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def split_syslog(line):
    """(program, host, message) from one syslog datagram, or None."""
    line = line.strip().lstrip("\ufeff")
    m = _RFC5424.match(line) or _RFC3164.match(line)
    if not m:
        return None
    app = m.group("app").lower()
    return app, (m.group("host") or ""), m.group("msg").lstrip("\ufeff")


def parse_filterlog(msg):
    """One pfSense/OPNsense filterlog CSV line → dict, or None.

    Layout (pfSense docs, "Filter Log Format"): rule, subrule, anchor, tracker,
    interface, reason, action, direction, ipver, then the IPv4 or IPv6 header
    fields, then ports for TCP/UDP.
    """
    f = msg.strip().split(",")
    if len(f) < 9:
        return None
    iface, action, direction, ipver = f[4], f[6], f[7], f[8]
    if ipver == "4" and len(f) >= 20:
        proto, src, dst, rest = f[16].lower(), f[18], f[19], 20
    elif ipver == "6" and len(f) >= 17:
        proto, src, dst, rest = f[12].lower(), f[15], f[16], 17
    else:
        return None
    src, dst = _ip(src), _ip(dst)
    if not src or not dst:
        return None
    sport = dport = None
    if proto in ("tcp", "udp") and len(f) > rest + 1:
        sport, dport = _port(f[rest]), _port(f[rest + 1])
    return {"kind": "block", "action": action, "direction": direction,
            "iface": iface[:32], "proto": proto[:16], "src": src, "dst": dst,
            "sport": sport, "dport": dport}


def _hostport(tok):
    """'1.2.3.4:80' / '[2001:db8::1]:80' / '2001:db8::1' → (ip, port|None)."""
    tok = tok.strip()
    if tok.startswith("["):
        host, _, rest = tok[1:].partition("]")
        return _ip(host), _port(rest.lstrip(":")) if rest else None
    ip = _ip(tok)
    if ip:
        return ip, None
    host, _, port = tok.rpartition(":")
    return _ip(host), _port(port)


def parse_ids(msg):
    """A Snort/Suricata syslog alert → dict, or None.

    e.g. `[1:2402000:6788] ET DROP Dshield Block Listed Source [Classification:
    Misc Attack] [Priority: 2] {TCP} 45.9.148.10:54321 -> 203.0.113.7:443`
    """
    sid = _SID.search(msg)
    if not sid:
        return None
    rest = msg[sid.end():]
    flow = _FLOW.search(rest)
    if not flow:
        return None
    src, sport = _hostport(flow.group("src"))
    dst, dport = _hostport(flow.group("dst"))
    if not src or not dst:
        return None
    sig = _SIG_END.split(rest[:flow.start()], maxsplit=1)[0].strip()
    cls = _CLASS.search(rest)
    prio = _PRIO.search(rest)
    return {"kind": "ids", "proto": flow.group("proto").lower()[:16],
            "src": src, "dst": dst, "sport": sport, "dport": dport,
            "sig": f"{sig[:200]}" + (f" ({cls.group(1).strip()[:60]})" if cls else ""),
            "sid": f"{sid.group(1)}:{sid.group(2)}",
            "priority": int(prio.group(1)) if prio else None}


def parse_line(line):
    """One syslog line → a fw_events record dict, or None if it isn't a WAN
    block / IDS alert worth keeping."""
    parts = split_syslog(line)
    if not parts:
        return None
    app, host, msg = parts
    if app == "filterlog":
        rec = parse_filterlog(msg)
        if not rec or rec["action"] != "block" or rec["direction"] != "in":
            return None
        if config.FWLOG_INTERFACES and rec["iface"] not in config.FWLOG_INTERFACES:
            return None
        if not is_public(rec["src"]):
            return None           # internal blocks (VLAN isolation etc.) aren't "the internet"
    elif app.startswith(IDS_PROGRAMS):
        rec = parse_ids(msg)
        if not rec:
            return None
    else:
        return None
    rec["sensor"] = host[:64]
    return rec


# ---- live state ------------------------------------------------------------
STATS = {"enabled": False, "listening": False, "listen": "", "error": "",
         "socket": "",                    # "systemd" (held across restarts) or "own"
         "received": 0, "accepted": 0, "ignored": 0, "rejected_sender": 0,
         "dropped": 0, "stored": 0, "last_rx": 0.0, "last_sender": ""}

SD_LISTEN_FDS_START = 3                   # sd_listen_fds(3): passed fds start here
SILENCE_EXPECT = 20                       # blocks that should have arrived before we call it silent
SILENCE_MIN_HISTORY = 3600                # seconds of block history needed to know the usual rate


def _sender_nets():
    nets = []
    for s in config.FWLOG_ALLOWED_SENDERS:
        try:
            nets.append(ipaddress.ip_network(str(s), strict=False))
        except ValueError:
            log.error("firewall_log.allowed_senders: %r is not an IP/CIDR — ignored", s)
    return nets


def parse_listen(spec):
    """'10.0.0.5:5514' / '[::]:5514' / '5514' → (host, port)."""
    spec = str(spec).strip()
    if spec.isdigit():
        return "127.0.0.1", int(spec)
    if spec.startswith("["):
        host, _, port = spec[1:].partition("]:")
    else:
        host, _, port = spec.rpartition(":")
    return host, int(port)


def _systemd_fds():
    """File descriptors systemd passed this process (socket activation)."""
    try:
        if int(os.environ.get("LISTEN_PID", "0")) != os.getpid():
            return []                     # meant for a parent, or not set at all
        n = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return []
    return list(range(SD_LISTEN_FDS_START, SD_LISTEN_FDS_START + max(n, 0)))


def _same_host(a, b):
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return a == b


def held_socket(host, port, fds=None):
    """The UDP socket systemd holds for us on host:port, or None.

    Returns a duplicate, so closing it (shutdown, or a supervisor restart of
    run()) leaves systemd's descriptor, and the bound port, in place. Other
    passed descriptors are left untouched."""
    for fd in (_systemd_fds() if fds is None else fds):
        try:
            probe = socket.socket(fileno=fd)
        except OSError:                   # not a socket
            continue
        try:
            if probe.type != socket.SOCK_DGRAM or probe.family not in (
                    socket.AF_INET, socket.AF_INET6):
                continue
            h, p = probe.getsockname()[:2]
            if p != port or not _same_host(h, host):
                log.warning("firewall log: systemd passed a UDP socket on %s:%d but "
                            "firewall_log.listen is %s:%d — not using it", h, p, host, port)
                continue
            os.set_inheritable(fd, False)  # keep it out of child processes
            return socket.socket(fileno=os.dup(fd))
        finally:
            probe.detach()                # never close systemd's descriptor
    return None


def silence_status(conn, now=None):
    """Has the firewall's stream of blocks stopped?

    Internet scanning hits a WAN all day, so blocks arrive steadily. When a feed
    that usually logs several a minute logs none for `silence_alert_minutes`,
    the firewall has stopped sending — most often because its syslogd gave up
    on this destination after a failed send. Judged on blocks only: IDS alerts
    come in bursts with long, normal gaps."""
    now = now or time.time()
    first, last, n = conn.execute(
        "SELECT MIN(ts), MAX(ts), SUM(count) FROM fw_events "
        "WHERE kind = 'block' AND ts >= ?", (now - 86400,)).fetchone()
    out = {"silent_secs": None, "rate_per_min": None, "alert": False}
    if not last:
        return out
    out["silent_secs"] = round(now - last)
    span = last - first
    if span < SILENCE_MIN_HISTORY or (n or 0) < SILENCE_EXPECT:
        return out                        # too little history to know what's normal
    rate = n / (span / 60)
    out["rate_per_min"] = round(rate, 2)
    limit = config.FWLOG_SILENCE_MINUTES * 60
    out["alert"] = bool(limit and now - last >= limit
                        and rate * (now - last) / 60 >= SILENCE_EXPECT)
    return out


class Collector(asyncio.DatagramProtocol):
    """UDP syslog receiver. Coalesces repeats (same source, kind, port, proto)
    between flushes into one row with a count, so a flood or a port-sweep can't
    turn into a write storm on the shared SQLite connection."""

    def __init__(self, conn):
        self.conn = conn
        self.nets = _sender_nets()
        self.pending = {}
        self._bucket = float(config.FWLOG_MAX_RATE)
        self._bucket_ts = time.monotonic()

    def _allowed(self, addr):
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return False
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return any(a in n for n in self.nets)

    def _take_token(self):
        now = time.monotonic()
        rate = float(config.FWLOG_MAX_RATE)
        self._bucket = min(rate, self._bucket + (now - self._bucket_ts) * rate)
        self._bucket_ts = now
        if self._bucket < 1:
            return False
        self._bucket -= 1
        return True

    def datagram_received(self, data, addr):
        STATS["received"] += 1
        if not self._allowed(addr[0]):
            STATS["rejected_sender"] += 1
            return
        STATS["last_rx"] = time.time()
        STATS["last_sender"] = addr[0]
        if not self._take_token():
            STATS["dropped"] += 1
            return
        self.feed(data[:MAX_DATAGRAM].decode("utf-8", "replace"))

    def feed(self, line, now=None):
        rec = parse_line(line)
        if not rec:
            STATS["ignored"] += 1
            return
        STATS["accepted"] += 1
        key = (rec["kind"], rec["src"], rec.get("dport"), rec.get("proto"), rec.get("sig"))
        cur = self.pending.get(key)
        if cur:
            cur["count"] += 1
            cur["ts"] = now or time.time()
            return
        if len(self.pending) >= MAX_PENDING:
            STATS["dropped"] += 1
            return
        rec["ts"] = now or time.time()
        rec["count"] = 1
        self.pending[key] = rec

    def flush(self):
        if not self.pending:
            return 0
        rows = [(r["ts"], r["kind"], r["src"], r["dst"], r.get("sport"), r.get("dport"),
                 r.get("proto"), r.get("iface"), r.get("sig"), r.get("sid"),
                 r.get("priority"), r.get("sensor"), r["count"])
                for r in self.pending.values()]
        self.pending = {}
        self.conn.executemany(
            "INSERT INTO fw_events(ts, kind, src, dst, sport, dport, proto, iface, "
            "sig, sid, priority, sensor, count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        self.conn.commit()
        STATS["stored"] += len(rows)
        return len(rows)


async def run(conn):
    """Listen for firewall syslog until cancelled. Refuses to start without an
    explicit sender allowlist — an open syslog port is an injection point."""
    STATS["enabled"] = True
    STATS["listen"] = config.FWLOG_LISTEN
    if not _sender_nets():
        STATS["error"] = ("firewall_log.allowed_senders is empty — set it to your "
                          "firewall's IP; refusing to listen")
        log.error(STATS["error"])
        return
    try:
        host, port = parse_listen(config.FWLOG_LISTEN)
    except ValueError:
        STATS["error"] = f"firewall_log.listen {config.FWLOG_LISTEN!r} is not host:port"
        log.error(STATS["error"])
        return
    loop = asyncio.get_running_loop()
    collector = Collector(conn)
    sock = held_socket(host, port)
    try:
        if sock:
            transport, _ = await loop.create_datagram_endpoint(lambda: collector, sock=sock)
        else:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: collector, local_addr=(host, port))
    except OSError as exc:
        STATS["error"] = f"cannot listen on {host}:{port}: {exc}"
        raise
    STATS["listening"], STATS["error"] = True, ""
    STATS["socket"] = "systemd" if sock else "own"
    log.info("firewall log: listening on udp %s:%d for %s%s", host, port,
             ", ".join(map(str, collector.nets)),
             " (socket held by systemd across restarts)" if sock else "")
    try:
        while True:
            await asyncio.sleep(FLUSH_SECS)
            collector.flush()
    finally:
        STATS["listening"] = False
        transport.close()
        try:
            collector.flush()
        except Exception:                 # shutting down; the DB may be closing too
            pass


def stats():
    out = dict(STATS)
    out["enabled"] = config.FWLOG_ENABLED
    return out

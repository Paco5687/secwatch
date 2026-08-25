"""Who owns this netblock? — RDAP enrichment for egress alerts.

An alert that says "new outbound connection to 66.33.60.35" is the start of a
research project. One that says "66.33.60.35 (Vercel, Inc)" is a judgement you
can make at a glance. That difference is the whole point of this module.

Why RDAP and not a DNS-log integration: reverse DNS is empty for most CDN and
PaaS addresses (which is exactly when you most want to know who you're talking
to), and pulling from a DNS server on another network segment would mean the
monitored host initiating connections INTO that segment — the precise thing a
DMZ boundary exists to prevent. RDAP needs only outbound 443 to a public
registry, so it adds no inbound path and no new trust relationship.

Everything here is best-effort. A failed or slow lookup degrades to a bare IP;
it must never delay detection or block the event loop. Call warm() from a worker
thread, then lookup() from anywhere — lookup() only ever reads the cache.
"""
import ipaddress
import json
import logging
import threading
import time
import urllib.request

from . import config

log = logging.getLogger("secwatch.rdap")

CACHE_FILE = config.DB_PATH.parent / "rdap-cache.json"
TTL = 30 * 86400          # netblock ownership changes on the order of years
NEG_TTL = 6 * 3600        # don't hammer a registry that just failed us
TIMEOUT = 6
_lock = threading.Lock()
_cache = None             # {"nets": [...], "neg": {ip: ts}}


def _load():
    global _cache
    if _cache is not None:
        return _cache
    try:
        with open(CACHE_FILE) as f:
            data = json.load(f)
        _cache = {"nets": data.get("nets", []), "neg": data.get("neg", {})}
    except (OSError, ValueError):
        _cache = {"nets": [], "neg": {}}
    return _cache


def _save():
    try:
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = CACHE_FILE.with_suffix(".tmp")
        with open(tmp, "w") as f:
            json.dump(_cache, f)
        tmp.replace(CACHE_FILE)
    except OSError as exc:
        log.debug("rdap cache write failed: %s", exc)


def _as_int(addr):
    try:
        return int(ipaddress.ip_address(addr))
    except ValueError:
        return None


def lookup(ip):
    """Cached owner label for `ip`, or "" — NEVER touches the network.

    Safe to call from the event loop. Populate the cache with warm() first.
    """
    c = _load()
    n = _as_int(ip)
    if n is None:
        return ""
    now = time.time()
    with _lock:
        for e in c["nets"]:
            if e["start"] <= n <= e["end"] and now - e["ts"] < TTL:
                return e["label"]
    return ""


def _query(ip):
    """One RDAP call. ARIN redirects to the owning RIR for out-of-region space,
    and urllib follows that, so a single entry point covers all five."""
    url = f"https://rdap.arin.net/registry/ip/{ip}"
    req = urllib.request.Request(url, headers={
        "User-Agent": "secwatch", "Accept": "application/rdap+json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _label(d):
    """'Vercel, Inc — VERCEL-02' from an RDAP response. Org name is what a human
    actually reasons about; the netblock name disambiguates."""
    org = ""
    for ent in d.get("entities", []) or []:
        va = ent.get("vcardArray")
        if va and len(va) > 1:
            for item in va[1]:
                if isinstance(item, list) and len(item) > 3 and item[0] == "fn":
                    org = str(item[3]).strip()
                    break
        if org:
            break
    net = (d.get("name") or "").strip()
    if org and net and org.lower() != net.lower():
        return f"{org} — {net}"
    return org or net


def warm(ips):
    """Resolve and cache owners for `ips`. BLOCKING — run in a worker thread.

    Returns the number newly cached. Failures are negatively cached so a
    registry outage can't turn into a lookup storm every poll.
    """
    if not config.RDAP_ENABLED:
        return 0
    c = _load()
    now = time.time()
    added = 0
    for ip in list(ips)[: config.RDAP_MAX_PER_CYCLE]:
        if lookup(ip):
            continue
        with _lock:
            if now - c["neg"].get(ip, 0) < NEG_TTL:
                continue
        try:
            d = _query(ip)
            start, end = _as_int(d.get("startAddress")), _as_int(d.get("endAddress"))
            label = _label(d)
            if start is None or end is None or not label:
                raise ValueError("incomplete RDAP response")
            with _lock:
                c["nets"].append({"start": start, "end": end,
                                  "label": label[:120], "ts": now})
                c["nets"] = c["nets"][-2000:]      # bound the cache
                c["neg"].pop(ip, None)
            added += 1
            log.debug("rdap %s -> %s", ip, label)
        except Exception as exc:                   # network, parse, anything
            log.debug("rdap lookup failed for %s: %s", ip, exc)
            with _lock:
                c["neg"][ip] = now
                if len(c["neg"]) > 500:
                    c["neg"] = dict(sorted(c["neg"].items(),
                                           key=lambda kv: kv[1])[-500:])
    if added:
        with _lock:
            _save()
    return added

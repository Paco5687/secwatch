"""Never ban a verified search-engine crawler.

Verification is the method the search engines themselves document: the address's
reverse-DNS name ends in the engine's domain (config.CRAWLER_DOMAINS) AND that name
resolves back to the same address. The User-Agent proves nothing — scanners rotate
through Googlebot / bingbot / Applebot UAs precisely because some sites wave them
through. The UA is only used to decide whether a DNS lookup is worth doing.

Lookups run in a worker thread with a hard timeout (the caller is the detection
loop) and are cached, so each address costs at most one lookup per cache period.
"""
import concurrent.futures
import ipaddress
import logging
import re
import socket
import time

from . import config

log = logging.getLogger("secwatch.crawlers")

# UAs that claim to be a search engine we can verify. Broad on purpose: a false
# match only costs a (cached) DNS lookup; a miss would let a real crawler be banned.
CLAIM_RE = re.compile(r"(?i)google|bing|msnbot|adidxbot|applebot|yandex")

LOOKUP_TIMEOUT = 2.0
TTL_VERIFIED = 24 * 3600
TTL_NOT_VERIFIED = 6 * 3600
TTL_UNKNOWN = 600          # lookup timed out: try again later, don't stall every hit
MAX_CACHE = 5000

_cache = {}   # ip -> (crawler hostname | "" , expires)
_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2,
                                              thread_name_prefix="secwatch-crawler-dns")


def claims_crawler(ua):
    return bool(ua) and bool(CLAIM_RE.search(ua))


def _domain_ok(name):
    name = name.rstrip(".").lower()
    return any(name == d or name.endswith("." + d) for d in config.CRAWLER_DOMAINS)


def _fcrdns(ip):
    """Forward-confirmed reverse DNS → the verified hostname, or ""."""
    want = ipaddress.ip_address(ip)
    try:
        host, aliases, _ = socket.gethostbyaddr(ip)
    except OSError:          # no PTR record (herror) or resolver failure
        return ""
    for name in [host, *aliases]:
        if not _domain_ok(name):
            continue
        try:
            infos = socket.getaddrinfo(name, None)
        except OSError:
            continue
        for info in infos:
            try:
                if ipaddress.ip_address(info[4][0].split("%", 1)[0]) == want:
                    return name.rstrip(".").lower()
            except ValueError:
                continue
    return ""


def _remember(ip, name, ttl, now):
    if len(_cache) >= MAX_CACHE:
        for k in [k for k, (_, exp) in _cache.items() if exp <= now]:
            del _cache[k]
        if len(_cache) >= MAX_CACHE:
            _cache.clear()
    _cache[ip] = (name, now + ttl)


def verified(ip, ua=None, now=None):
    """The verified crawler hostname for `ip`, or "".

    Does a DNS lookup only when `ua` claims to be a search engine; with no UA
    (manual / cluster / community bans, or the actuator's write-time filter) it
    only consults the cache of earlier verifications."""
    if not config.CRAWLER_VERIFY:
        return ""
    now = now or time.time()
    hit = _cache.get(ip)
    if hit and hit[1] > now:
        return hit[0]
    if not claims_crawler(ua):
        return ""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return ""
    fut = _pool.submit(_fcrdns, ip)
    try:
        name = fut.result(timeout=LOOKUP_TIMEOUT)
    except concurrent.futures.TimeoutError:
        log.warning("crawler check for %s timed out after %.1fs — treating as "
                    "unverified", ip, LOOKUP_TIMEOUT)
        _remember(ip, "", TTL_UNKNOWN, now)
        return ""
    _remember(ip, name, TTL_VERIFIED if name else TTL_NOT_VERIFIED, now)
    if name:
        log.info("verified search-engine crawler %s (%s)", ip, name)
    return name

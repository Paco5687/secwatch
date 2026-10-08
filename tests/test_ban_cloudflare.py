"""Bans behind a CDN: visitor-address parsing, the Traefik visitor-header routers,
never-ban protections (Cloudflare v4+v6, verified crawlers) and not counting
origin-bypass refusals toward the scan ban. Ban file, DB, allowlist and DNS are
all isolated — nothing here touches a real deployment or the network."""
import json
import re
import socket
import time

import pytest
import yaml

from secwatch import allowlist, ban, banactuators, config, crawlers, db, detect, parser


@pytest.fixture
def iso(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "secwatch.db")
    monkeypatch.setattr(config, "ALLOWLIST_FILE", tmp_path / "allow.json")
    monkeypatch.setattr(config, "BANS_FILE", tmp_path / "secwatch-bans.yml")
    monkeypatch.setattr(config, "BAN_ACTUATOR", "traefik")
    monkeypatch.setattr(config, "BAN_VISITOR_HEADER", "")
    monkeypatch.setattr(config, "CRAWLER_VERIFY", True)
    monkeypatch.setattr(crawlers, "_cache", {})
    # no real DNS, ever: a test that needs it installs its own fakes
    def _no_dns(*a, **k):
        raise AssertionError("unexpected DNS lookup")
    monkeypatch.setattr(socket, "gethostbyaddr", _no_dns)
    monkeypatch.setattr(socket, "getaddrinfo", _no_dns)
    return tmp_path


def _line(client_host, client_addr, status=200, origin=200, router="site-https@file",
          ua="Mozilla/5.0", path="/"):
    return json.dumps({
        "ClientAddr": client_addr, "ClientHost": client_host, "RequestHost": "example.com",
        "RequestMethod": "GET", "RequestPath": path, "DownstreamStatus": status,
        "OriginStatus": origin, "RouterName": router, "request_User-Agent": ua,
    })


# ---- parser -----------------------------------------------------------------

def test_parser_uses_rightmost_forwarded_address():
    # visitor sent its own X-Forwarded-For; the CDN appended the real address
    rec = parser.parse_traefik(_line("10.0.0.1,45.148.10.119", "162.158.1.1:4433"))
    assert rec["ip"] == "45.148.10.119"
    assert rec["peer"] == "162.158.1.1"


def test_parser_direct_and_ipv6_peer_canonical():
    rec = parser.parse_traefik(_line("", "[2001:DB8:0:0::1]:443", origin=0))
    assert rec["ip"] == "2001:db8::1" and rec["peer"] == "2001:db8::1"
    assert rec["origin_status"] == 0
    rec = parser.parse_traefik(_line("2A06:98C0:3600:0::103", "162.158.1.1:1"))
    assert rec["ip"] == "2a06:98c0:3600::103"


# ---- Traefik visitor-header rule ---------------------------------------------

def test_visitor_regex_is_anchored_exact_and_backslash_free():
    rx = banactuators.visitor_regex(["45.138.12.89", "2602:FA59:10:172::1"])
    assert "\\" not in rx
    r = re.compile(rx)   # Go RE2 and Python agree on this subset
    assert r.fullmatch("45.138.12.89") and r.search("45.138.12.89")
    assert r.search("2602:fa59:10:172::1") and r.search("2602:FA59:10:172::1")
    for near_miss in ("45.138.12.8", "145.138.12.89", "45.138.12.890", "45x138x12x89",
                      " 45.138.12.89", "2602:fa59:10:172::10", ""):
        assert not r.search(near_miss), near_miss


def test_visitor_regex_rejects_non_addresses():
    with pytest.raises(ValueError):
        banactuators.visitor_regex(["45.138.12.89`) || PathPrefix(`/"])


def test_header_off_output_is_the_classic_clientip_file(iso):
    content = banactuators.traefik_content(["9.9.9.9", "2001:db8::1"])
    assert content == (
        banactuators._HEADER + 'http:\n  routers:\n    secwatch-ban-web:\n'
        '      rule: "ClientIP(`9.9.9.9`) || ClientIP(`2001:db8::1`)"\n'
        '      priority: 2000000\n      entryPoints: [ "web" ]\n'
        '      middlewares: [ "secwatch-deny-all" ]\n      service: noop@internal\n'
        '    secwatch-ban-websecure:\n'
        '      rule: "ClientIP(`9.9.9.9`) || ClientIP(`2001:db8::1`)"\n'
        '      priority: 2000000\n      entryPoints: [ "websecure" ]\n'
        '      middlewares: [ "secwatch-deny-all" ]\n      service: noop@internal\n'
        '      tls: {}\n  middlewares:\n    secwatch-deny-all:\n      ipWhiteList:\n'
        '        sourceRange:\n          - "255.255.255.255/32"\n')


def test_header_on_adds_separate_visitor_routers(iso, monkeypatch):
    monkeypatch.setattr(config, "BAN_VISITOR_HEADER", "Cf-Connecting-Ip")
    content = banactuators.traefik_content(["9.9.9.9", "2001:db8::1"])
    assert "\\" not in content
    routers = yaml.safe_load(content)["http"]["routers"]
    assert set(routers) == {"secwatch-ban-web", "secwatch-ban-websecure",
                            "secwatch-ban-visitor-web", "secwatch-ban-visitor-websecure"}
    v = routers["secwatch-ban-visitor-websecure"]
    assert v["rule"] == ("HeadersRegexp(`Cf-Connecting-Ip`, "
                         "`(?i)^(?:9[.]9[.]9[.]9|2001:db8::1)$`)")
    assert v["tls"] == {} and v["entryPoints"] == ["websecure"]
    assert v["middlewares"] == ["secwatch-deny-all"] and v["priority"] == 1999999
    assert "tls" not in routers["secwatch-ban-visitor-web"]
    # the ClientIP routers are unchanged
    assert routers["secwatch-ban-web"]["rule"] == "ClientIP(`9.9.9.9`) || ClientIP(`2001:db8::1`)"


def test_no_bans_means_no_routers_even_with_header(iso, monkeypatch):
    monkeypatch.setattr(config, "BAN_VISITOR_HEADER", "Cf-Connecting-Ip")
    assert banactuators.traefik_content([]) == banactuators._TRAEFIK_EMPTY


def test_invalid_header_name_is_ignored(iso, monkeypatch):
    monkeypatch.setattr(config, "BAN_VISITOR_HEADER", "X-Evil`) || Path(`/")
    content = banactuators.traefik_content(["9.9.9.9"])
    assert "visitor" not in content and "HeadersRegexp" not in content


def test_failed_validation_keeps_current_file(iso, monkeypatch):
    config.BANS_FILE.write_text("previous\n")
    monkeypatch.setattr(banactuators, "_traefik_valid", lambda c, i: False)
    banactuators.sync(["9.9.9.9"])
    assert config.BANS_FILE.read_text() == "previous\n"


def test_sync_writes_valid_file(iso, monkeypatch):
    monkeypatch.setattr(config, "BAN_VISITOR_HEADER", "Cf-Connecting-Ip")
    banactuators.sync(["9.9.9.9"])
    doc = yaml.safe_load(config.BANS_FILE.read_text())
    assert len(doc["http"]["routers"]) == 4


# ---- never-ban protections ---------------------------------------------------

def test_cloudflare_ipv6_and_workers_address_are_exempt(iso):
    conn = db.connect()
    ok, msg = ban.add(conn, "2a06:98c0:3600::103", rule="secret_probe")
    assert not ok and "Cloudflare" in msg
    ok, _ = ban.add(conn, "2606:4700::1", rule="scan")
    assert not ok


def test_enforceable_drops_protected_rows_already_in_the_db(iso):
    allowlist.add("8.8.4.0/24")
    keep = ban.enforceable(["9.9.9.9", "2a06:98c0:3600::103", "162.158.1.1",
                            "127.0.0.1", "8.8.4.4", "not-an-ip"])
    assert keep == ["9.9.9.9"]


def test_write_file_never_enforces_protected_rows(iso, monkeypatch):
    monkeypatch.setattr(config, "BAN_VISITOR_HEADER", "Cf-Connecting-Ip")
    conn = db.connect()
    now = time.time()
    for ip in ("9.9.9.9", "2a06:98c0:3600::103"):   # 2nd predates the v6 exemption
        conn.execute("INSERT INTO bans(ip,rule,reason,created,expires,banned_by) "
                     "VALUES(?,?,?,?,?,?)", (ip, "scan", "", now, now + 3600, "auto"))
    conn.commit()
    ban.write_file(conn)
    text = config.BANS_FILE.read_text()
    assert "9[.]9[.]9[.]9" in text and "ClientIP(`9.9.9.9`)" in text
    assert "2a06" not in text


# ---- crawler verification ----------------------------------------------------

def _fake_dns(monkeypatch, ptr, forward):
    calls = []

    def gethostbyaddr(ip):
        calls.append(ip)
        if ip not in ptr:
            raise socket.herror(1, "no PTR")
        return ptr[ip], [], [ip]

    def getaddrinfo(name, port):
        if name not in forward:
            raise socket.gaierror(-2, "NXDOMAIN")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in forward[name]]

    monkeypatch.setattr(socket, "gethostbyaddr", gethostbyaddr)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return calls


BING = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0)"
GBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def test_real_bingbot_is_verified(iso, monkeypatch):
    name = "msnbot-40-77-167-1.search.msn.com"
    _fake_dns(monkeypatch, {"40.77.167.1": name}, {name: ["40.77.167.1"]})
    assert crawlers.verified("40.77.167.1", BING) == name
    # cached: a later ban attempt without a UA is refused too
    conn = db.connect()
    ok, msg = ban.add(conn, "40.77.167.1", rule="scan")
    assert not ok and "crawler" in msg


def test_impostor_ua_on_cloud_vm_is_not_verified(iso, monkeypatch):
    name = "26.61.85.34.bc.googleusercontent.com"
    _fake_dns(monkeypatch, {"34.85.61.26": name}, {name: ["34.85.61.26"]})
    assert crawlers.verified("34.85.61.26", GBOT) == ""


def test_ptr_without_forward_confirmation_is_not_verified(iso, monkeypatch):
    # attacker controls its own PTR record and points it at a crawler name
    _fake_dns(monkeypatch, {"9.9.9.9": "crawl-1.googlebot.com"},
              {"crawl-1.googlebot.com": ["66.249.66.1"]})
    assert crawlers.verified("9.9.9.9", GBOT) == ""


def test_lookalike_domain_is_not_verified(iso, monkeypatch):
    _fake_dns(monkeypatch, {"9.9.9.9": "crawl.evilgooglebot.com"},
              {"crawl.evilgooglebot.com": ["9.9.9.9"]})
    assert crawlers.verified("9.9.9.9", GBOT) == ""


def test_no_dns_unless_ua_claims_a_search_engine(iso, monkeypatch):
    calls = _fake_dns(monkeypatch, {}, {})
    assert crawlers.verified("9.9.9.9", "Mozilla/5.0 (Windows NT 10.0)") == ""
    assert crawlers.verified("9.9.9.9", None) == ""
    assert calls == []


def test_dns_timeout_counts_as_unverified(iso, monkeypatch):
    monkeypatch.setattr(crawlers, "LOOKUP_TIMEOUT", 0.05)
    monkeypatch.setattr(crawlers, "_fcrdns", lambda ip: time.sleep(0.5) or "x.googlebot.com")
    assert crawlers.verified("9.9.9.9", GBOT) == ""


# ---- detection engine --------------------------------------------------------

def _engine(iso, monkeypatch):
    monkeypatch.setattr(config, "SCAN_4XX_LIMIT", 5)
    monkeypatch.setattr(config, "AUTOBAN", True)
    monkeypatch.setattr(config, "GENERIC_COUNTER_EXCLUSIONS", [])
    conn = db.connect()
    banned = []
    eng = detect.Engine(conn, alert_cb=lambda e: None,
                        ban_cb=lambda ip, rule, detail: banned.append((ip, rule)))
    return eng, banned


def _rec(ip, peer, status, origin, router="site-https@file", ua="Mozilla/5.0"):
    return {"ip": ip, "peer": peer, "status": status, "origin_status": origin,
            "router": router, "path": "/product/1", "ua": ua,
            "host": "example.com", "method": "GET"}


def test_origin_bypass_refusals_do_not_feed_the_scan_ban(iso, monkeypatch):
    eng, banned = _engine(iso, monkeypatch)
    eng.feed(_rec("9.9.9.9", "162.158.1.1", 200, 200), now=1000)   # router is behind CF
    for i in range(10):   # stale-DNS crawler refused by the Cloudflare-only allowlist
        eng.feed(_rec("8.8.8.8", "8.8.8.8", 403, 0), now=1001 + i)
    assert banned == []


def test_proxy_403_on_a_router_never_seen_behind_cloudflare_still_counts(iso, monkeypatch):
    eng, banned = _engine(iso, monkeypatch)
    for i in range(5):
        eng.feed(_rec("8.8.8.8", "8.8.8.8", 403, 0, router="lan-only@file"), now=1000 + i)
    assert banned == [("8.8.8.8", "scan")]


def test_app_403s_and_secwatch_refusals_still_count(iso, monkeypatch):
    eng, banned = _engine(iso, monkeypatch)
    eng.feed(_rec("9.9.9.9", "162.158.1.1", 200, 200), now=1000)
    for i in range(3):    # the app itself answered 403
        eng.feed(_rec("8.8.8.8", "8.8.8.8", 403, 403), now=1001 + i)
    for i in range(2):    # secwatch's own routers (e.g. wp-block)
        eng.feed(_rec("8.8.8.8", "8.8.8.8", 403, 0, router="secwatch-wp-block@file"),
                 now=1004 + i)
    assert banned == [("8.8.8.8", "scan")]


def test_verified_crawler_is_detected_but_not_banned(iso, monkeypatch):
    eng, banned = _engine(iso, monkeypatch)
    name = "msnbot-40-77-167-1.search.msn.com"
    _fake_dns(monkeypatch, {"40.77.167.1": name}, {name: ["40.77.167.1"]})
    for i in range(6):
        eng.feed(_rec("40.77.167.1", "40.77.167.1", 404, 404, ua=BING), now=1000 + i)
    assert banned == []
    assert eng.conn.execute(
        "SELECT COUNT(*) FROM events WHERE ip='40.77.167.1' AND rule='scan'").fetchone()[0] == 1


def test_impostor_crawler_is_still_banned(iso, monkeypatch):
    eng, banned = _engine(iso, monkeypatch)
    name = "26.61.85.34.bc.googleusercontent.com"
    _fake_dns(monkeypatch, {"34.85.61.26": name}, {name: ["34.85.61.26"]})
    eng.feed(_rec("34.85.61.26", "162.158.1.1", 404, 404, ua=GBOT) | {"path": "/.env"},
             now=1000)
    assert banned == [("34.85.61.26", "secret_probe")]

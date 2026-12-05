"""Threat map aggregation: who gets drawn (never you), the KPI totals, and the
fixed-rule threat level."""
import ipaddress
import time

import pytest

from secwatch import config, db, detect, geoip, threatmap

NOW = 1_796_400_000.0
WAN = "73.162.80.15"
GEO = {
    "45.9.148.10": {"cc": "NL", "country": "Netherlands", "city": "Amsterdam",
                    "lat": 52.37, "lon": 4.9, "org": "Nice IT"},
    "52.95.110.1": {"cc": "US", "country": "United States", "city": "New York",
                    "lat": 40.7, "lon": -74.0, "org": "Amazon.com, Inc."},
    "103.152.112.1": {"cc": "SG", "country": "Singapore", "lat": 1.35, "lon": 103.8},
    WAN: {"cc": "US", "country": "United States", "city": "Somewhere", "lat": 39.0, "lon": -94.5},
}


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(config, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    monkeypatch.setattr(config, "MAP_HOME_LAT", None)
    monkeypatch.setattr(config, "MAP_HOME_LON", None)
    monkeypatch.setattr(config, "MAP_HIDE_NETS", ["198.18.0.0/15", "8.8.8.0/24"])
    monkeypatch.setattr(config, "BAN_EXEMPT_NETS", ["104.16.0.0/13"])
    monkeypatch.setattr(config, "ALERT_QUIET_RULES", {"secret_probe"})
    monkeypatch.setattr(detect, "TRUSTED", [ipaddress.ip_network("127.0.0.0/8"),
                                            ipaddress.ip_network("20.1.2.0/24")])
    monkeypatch.setattr(geoip, "lookup", lambda ip: dict(GEO.get(ip, {})))
    monkeypatch.setattr(geoip, "status", lambda: {"city": {"type": "t"}, "attribution": ""})
    c = db.connect()
    yield c
    c.close()


def fw(conn, src, ago, kind="block", dport=23, count=1, priority=None, sig=None, dst=WAN):
    conn.execute("INSERT INTO fw_events(ts, kind, src, dst, dport, proto, sig, priority, count) "
                 "VALUES (?,?,?,?,?,?,?,?,?)",
                 (NOW - ago, kind, src, dst, dport, "tcp", sig, priority, count))


def ev(conn, ip, ago, rule="probe", severity="medium"):
    conn.execute("INSERT INTO events(ts, ip, rule, severity) VALUES (?,?,?,?)",
                 (NOW - ago, ip, rule, severity))


def test_sources_aggregate_and_you_are_never_drawn(conn):
    fw(conn, "45.9.148.10", 60, count=10)
    fw(conn, "45.9.148.10", 120, dport=22, count=4)
    fw(conn, "52.95.110.1", 300, kind="ids", priority=2, sig="ET SCAN x", dport=1433)
    for hidden in ("192.168.10.5", "20.1.2.3", "198.18.1.1", "8.8.8.8", "104.16.0.1", WAN):
        fw(conn, hidden, 60, count=50)
    ev(conn, "103.152.112.1", 30, rule="probe")
    ev(conn, "103.152.112.1", 30, rule="ssh_brute", severity="high")   # host rule, not edge
    conn.commit()
    d = threatmap.build(conn, "24h", is_edge_rule=lambda r: not r.startswith("ssh"), now=NOW)
    ips = {p["ip"]: p for p in d["ips"]}
    assert set(ips) == {"45.9.148.10", "52.95.110.1", "103.152.112.1"}
    nl = ips["45.9.148.10"]
    assert nl["block"] == 14 and nl["ports"][0] == [23, "tcp", 10] and nl["cc"] == "NL"
    assert ips["52.95.110.1"]["sigs"] == [["ET SCAN x", 1]]
    assert ips["103.152.112.1"]["edge"] == 1 and ips["103.152.112.1"]["rules"] == [["probe", 1]]
    assert d["ips"][0]["ip"] == "45.9.148.10"                      # busiest first
    assert d["home"]["source"] == "wan" and d["home"]["lat"] == 39.0
    assert [c["cc"] for c in d["countries"]][:1] == ["NL"]
    assert d["ports"][0] == {"port": 23, "proto": "tcp", "hits": 10}
    t = d["totals"]
    assert (t["blocks_1h"], t["ids_1h"], t["edge_1h"], t["ips_1h"]) == (14, 1, 1, 3)


def test_allowlisted_source_is_hidden(conn):
    from secwatch import allowlist
    allowlist.add("45.9.148.0/24")
    fw(conn, "45.9.148.10", 60)
    conn.commit()
    assert threatmap.build(conn, "1h", now=NOW)["ips"] == []


def test_configured_home_wins(conn, monkeypatch):
    monkeypatch.setattr(config, "MAP_HOME_LAT", 48.85)
    monkeypatch.setattr(config, "MAP_HOME_LON", 2.35)
    fw(conn, "45.9.148.10", 60)
    conn.commit()
    h = threatmap.build(conn, "1h", now=NOW)["home"]
    assert (h["lat"], h["lon"], h["source"]) == (48.85, 2.35, "config")


def test_window_selection_and_live_replay(conn):
    fw(conn, "45.9.148.10", 120)          # inside live (15 min)
    fw(conn, "52.95.110.1", 1800)         # inside 1h only
    fw(conn, "103.152.112.1", 7200)       # inside 24h only
    conn.commit()
    live = threatmap.build(conn, "live", now=NOW)
    assert [p["ip"] for p in live["ips"]] == ["45.9.148.10"]
    assert [e["ip"] for e in live["replay"]] == ["45.9.148.10"] and live["replay"][0]["lat"]
    assert {p["ip"] for p in threatmap.build(conn, "1h", now=NOW)["ips"]} == {
        "45.9.148.10", "52.95.110.1"}
    day = threatmap.build(conn, "24h", now=NOW)
    assert len(day["ips"]) == 3 and day["replay"] == []


def test_threat_low_when_only_background(conn):
    for h in range(2, 20):
        fw(conn, "45.9.148.10", h * 3600, count=300)
    fw(conn, "45.9.148.10", 60, count=310)
    conn.commit()
    th = threatmap.build(conn, "1h", now=NOW)["threat"]
    assert th["level"] == "low"


def test_threat_surge_needs_a_baseline(conn):
    fw(conn, "45.9.148.10", 60, count=5000)       # brand-new feed, big first hour
    conn.commit()
    d = threatmap.build(conn, "1h", now=NOW)
    assert d["totals"]["blocks_hourly_avg"] is None
    assert d["totals"]["block_srcs_hourly_avg"] is None
    assert d["threat"]["level"] == "low"


def wave(conn, n, ago, net="45.{}.0.{}", tag=0, count=1):
    """n distinct sources, each blocked `count` times, `ago` seconds back."""
    for i in range(n):
        fw(conn, net.format(tag + i // 250, i % 250 + 1), ago, count=count)


def usual(conn, per_hour=60):
    """18 hours of history with `per_hour` distinct sources in each hour."""
    for h in range(2, 20):
        wave(conn, per_hour, h * 3600, tag=h)


def test_threat_surge_counts_sources(conn):
    usual(conn)                                   # ~60 sources an hour
    wave(conn, 130, 60, tag=100)                  # 2.2x usual, over the MEDIUM floor
    conn.commit()
    d = threatmap.build(conn, "1h", now=NOW)
    assert d["totals"]["block_srcs_hourly_avg"] == 60.0
    assert d["totals"]["block_srcs_1h"] == 130
    th = d["threat"]
    assert th["level"] == "medium"
    assert th["reasons"][0] == "130 addresses blocked in the last hour — 2.2× the usual number"
    wave(conn, 130, 60, tag=101)                  # 260: over 4x usual and the HIGH floor
    conn.commit()
    assert threatmap.build(conn, "1h", now=NOW)["threat"]["level"] == "high"


def test_threat_few_chatty_sources_are_not_a_surge(conn):
    # A VPN relay retrying after a state reset: thousands of packets, three hosts.
    usual(conn)
    wave(conn, 3, 60, tag=100, count=800)
    conn.commit()
    d = threatmap.build(conn, "1h", now=NOW)
    assert d["totals"]["blocks_1h"] == 2400 and d["threat"]["level"] == "low"


def test_threat_hidden_sources_never_make_a_surge(conn):
    usual(conn)
    wave(conn, 300, 60, net="198.{}.0.{}", tag=18)   # inside hide_nets 198.18.0.0/15
    conn.commit()
    d = threatmap.build(conn, "1h", now=NOW)
    assert d["totals"]["block_srcs_1h"] == 0 and d["threat"]["level"] == "low"


def test_threat_surge_floor_keeps_a_quiet_wan_low(conn):
    usual(conn, per_hour=10)
    wave(conn, 60, 60, tag=100)                   # 6x usual, but only 60 sources
    conn.commit()
    assert threatmap.build(conn, "1h", now=NOW)["threat"]["level"] == "low"


def test_threat_high_on_priority_one_ids(conn):
    fw(conn, "52.95.110.1", 60, kind="ids", priority=1, sig="ET EXPLOIT x")
    conn.commit()
    th = threatmap.build(conn, "1h", now=NOW)["threat"]
    assert th["level"] == "high" and "priority-1" in th["reasons"][0]


def test_ids_level_follows_snort_priority(conn):
    # priority 3 ("Not Suspicious Traffic", http_inspect noise): on the map, level stays LOW
    fw(conn, "66.132.195.164", 60, kind="ids", priority=3, count=5,
       sig="(http_inspect) BARE BYTE UNICODE ENCODING (Not Suspicious Traffic)")
    conn.commit()
    d = threatmap.build(conn, "1h", now=NOW)
    assert d["totals"]["ids_1h"] == 5 and [p["ip"] for p in d["ips"]] == ["66.132.195.164"]
    assert d["threat"]["level"] == "low"
    assert "5 low-priority IDS alerts" in d["threat"]["reasons"][0]
    # priority 2 (a reputation-list hit) raises it to MEDIUM
    fw(conn, "91.92.40.12", 60, kind="ids", priority=2, sig="ET DROP Spamhaus DROP Listed")
    conn.commit()
    th = threatmap.build(conn, "1h", now=NOW)["threat"]
    assert th["level"] == "medium" and th["reasons"] == ["1 priority-2 IDS alert in the last hour"]


def test_ids_without_a_priority_counts_as_medium(conn):
    fw(conn, "91.92.40.12", 60, kind="ids", priority=None, sig="something odd")
    conn.commit()
    assert threatmap.build(conn, "1h", now=NOW)["threat"]["level"] == "medium"


def test_ids_counts_are_hits_not_rows(conn):
    fw(conn, "52.95.110.1", 60, kind="ids", priority=1, count=3, sig="ET EXPLOIT x")
    fw(conn, "52.95.110.1", 90, kind="ids", priority=3, count=2, sig="(http_inspect) y")
    conn.commit()
    d = threatmap.build(conn, "1h", now=NOW)
    t = d["totals"]
    assert (t["ids_1h"], t["ids_p1_1h"], t["ids_p2_1h"]) == (5, 3, 0)
    assert d["threat"]["level"] == "high"
    assert d["threat"]["reasons"] == ["3 priority-1 IDS alerts from the internet in the last hour"]


def test_unhandled_edge_detection_is_medium_but_quiet_rules_are_not(conn):
    ev(conn, "45.9.148.10", 60, rule="secret_probe", severity="high")
    conn.commit()
    assert threatmap.build(conn, "1h", now=NOW)["threat"]["level"] == "low"
    ev(conn, "52.95.110.1", 60, rule="cred_stuff", severity="high")
    conn.commit()
    assert threatmap.build(conn, "1h", now=NOW)["threat"]["level"] == "medium"
    conn.execute("INSERT INTO bans(ip, rule, reason, created, expires) VALUES (?,?,?,?,?)",
                 ("52.95.110.1", "cred_stuff", "", NOW, time.time() + 3600))
    conn.commit()
    assert threatmap.build(conn, "1h", now=NOW)["threat"]["level"] == "low"


def test_ip_detail(conn):
    fw(conn, "45.9.148.10", 60, count=3, dport=22)
    fw(conn, "45.9.148.10", 90, kind="ids", sig="ET SCAN SSH", priority=2, dport=22)
    conn.commit()
    d = threatmap.ip_detail(conn, "45.9.148.10", now=NOW)
    assert (d["blocks_24h"], d["ids_24h"]) == (3, 1)
    assert d["ports"] == [[22, "tcp", 4]] and d["sigs"] == [["ET SCAN SSH", 1]]
    assert d["geo"]["cc"] == "NL"

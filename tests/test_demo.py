"""Demo seeder: populates events, bans (varied sources), vulnerabilities (incl a
KEV), devices, and traffic — enough to make the dashboard look real, offline."""


def test_seed_populates(tmp_path, monkeypatch):
    from secwatch import config, db, demo
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "demo.db")
    conn = db.connect()
    counts = demo.seed(conn, now=1_700_000_000)
    assert counts["events"] > 5 and counts["bans"] >= 3 and counts["vulns"] >= 3

    assert conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"] == counts["events"]
    assert conn.execute("SELECT COUNT(*) c FROM bans").fetchone()["c"] == counts["bans"]
    # a KEV finding exists (drives the 'actively exploited' UI)
    assert conn.execute("SELECT COUNT(*) c FROM vulnerabilities WHERE in_kev=1").fetchone()["c"] >= 1
    # bans span more than one source (local + cluster + community)
    sources = {r["banned_by"] for r in conn.execute("SELECT banned_by FROM bans")}
    assert any(s.startswith("cluster:") for s in sources)
    assert "community" in sources
    # traffic minutes exist for sparklines
    assert conn.execute("SELECT COUNT(*) c FROM traffic").fetchone()["c"] > 0


def test_seed_fills_the_threat_map_offline(tmp_path, monkeypatch):
    """The demo's home page is the threat map: it must draw with no GeoIP
    database, show MEDIUM from its one recent priority-2 alert, and have
    something in the Live window."""
    from secwatch import config, db, demo, fwlog, geoip, threatmap
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "demo.db")
    monkeypatch.setattr(config, "ALLOWLIST_FILE", tmp_path / "allowlist.json")
    monkeypatch.setattr(geoip, "lookup", demo.geo)
    now = 1_700_000_000
    conn = db.connect()
    counts = demo.seed(conn, now=now)
    assert counts["fw_blocks"] > 500 and counts["fw_ids"] >= 5
    # every attacker is public (or the map would hide it) and has a location
    for ip, *_ in demo._ATTACKERS:
        assert fwlog.is_public(ip) and "lat" in demo.geo(ip)

    day = threatmap.build(conn, "24h", now=now)
    assert sum(1 for p in day["ips"] if p.get("lat") is not None) >= 30
    assert day["threat"]["level"] == "medium"
    assert "priority-2" in day["threat"]["reasons"][0]
    assert day["totals"]["block_srcs_hourly_avg"]          # 24h of history: a baseline
    assert threatmap.build(conn, "live", now=now)["replay"]

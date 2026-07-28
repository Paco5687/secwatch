"""Narrow generic-counter exclusions must prevent cross-app false-positive bans
without weakening probe detection on the excluded host."""

from secwatch import config, db, detect


def _engine(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "secwatch.db")
    monkeypatch.setattr(config, "GENERIC_COUNTER_EXCLUSIONS", [{
        "hosts": ["telemetry.example.com"],
        "path_re": r"^/api/entities/[A-Za-z0-9_-]+/query($|[?])",
        "rules": ["scan", "flood"],
    }])
    monkeypatch.setattr(config, "SCAN_4XX_LIMIT", 2)
    monkeypatch.setattr(config, "RATE_LIMIT", 3)
    monkeypatch.setattr(config, "AUTOBAN", True)
    conn = db.connect()
    banned = []
    engine = detect.Engine(
        conn,
        alert_cb=lambda event: None,
        ban_cb=lambda ip, rule, detail: banned.append((ip, rule)),
    )
    return conn, engine, banned


def _record(path, status=401):
    return {
        "ip": "8.8.8.8",
        "status": status,
        "path": path,
        "ua": "Mozilla/5.0",
        "host": "telemetry.example.com",
        "method": "GET",
    }


def test_polling_does_not_contaminate_global_scan_or_flood_counters(
        tmp_path, monkeypatch):
    conn, engine, banned = _engine(tmp_path, monkeypatch)

    for offset in range(10):
        engine.feed(_record("/api/entities/FitbitHeartRate/query"), now=1000 + offset)

    assert conn.execute(
        "SELECT COUNT(*) FROM events WHERE rule IN ('scan', 'flood')"
    ).fetchone()[0] == 0
    assert banned == []

    # Excluded requests must not prime the counters for a later unrelated request.
    engine.feed(_record("/api/session"), now=1011)
    assert banned == []
    engine.feed(_record("/api/session"), now=1012)
    assert banned == [("8.8.8.8", "scan")]


def test_probe_detection_still_bans_on_excluded_host(tmp_path, monkeypatch):
    conn, engine, banned = _engine(tmp_path, monkeypatch)

    engine.feed(_record("/.env", status=404), now=1000)

    row = conn.execute(
        "SELECT rule, severity FROM events WHERE rule='secret_probe'"
    ).fetchone()
    assert dict(row) == {"rule": "secret_probe", "severity": "high"}
    assert banned == [("8.8.8.8", "secret_probe")]

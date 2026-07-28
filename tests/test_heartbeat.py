"""Dead-man's-switch heartbeat: right URL, right status, best-effort."""
from secwatch import config, healthwatch, heartbeat


def _capture(monkeypatch):
    calls = []
    monkeypatch.setattr(heartbeat, "_get", lambda url, timeout=10: calls.append(url) or True)
    return calls


def test_healthy_pings_up_url(monkeypatch):
    calls = _capture(monkeypatch)
    monkeypatch.setattr(config, "HEARTBEAT_URL", "http://kuma/api/push/abc")
    monkeypatch.setattr(config, "HEARTBEAT_FAIL_URL", "")
    healthwatch.STATE.update(status="ok", checks={})
    assert heartbeat.send_once() is True
    assert len(calls) == 1
    assert "status=up" in calls[0] and calls[0].startswith("http://kuma/api/push/abc?")


def test_full_kuma_url_overrides_status_no_duplicates(monkeypatch):
    # user pastes Kuma's suggested URL verbatim — status/msg get SET, not appended
    calls = _capture(monkeypatch)
    monkeypatch.setattr(config, "HEARTBEAT_URL",
                        "http://kuma/api/push/abc?status=up&msg=OK&ping=")
    healthwatch.STATE.update(status="ok", checks={})
    heartbeat.send_once()
    assert calls[0].count("status=") == 1        # not duplicated
    assert "ping=" in calls[0]                    # other params preserved


def test_degraded_not_shadowed_by_base_status_up(monkeypatch):
    # THE important one: a degraded ping must say down even if the base URL carries
    # ?status=up (Kuma's default) — otherwise the alive-but-broken alert never fires
    calls = _capture(monkeypatch)
    monkeypatch.setattr(config, "HEARTBEAT_URL",
                        "http://kuma/api/push/abc?status=up&msg=OK&ping=")
    monkeypatch.setattr(config, "HEARTBEAT_FAIL_URL", "")
    healthwatch.STATE.update(status="degraded", checks={"db": {"ok": False}})
    heartbeat.send_once()
    assert "status=down" in calls[0]
    assert "status=up" not in calls[0]            # the base's up was overridden


def test_degraded_pings_down_and_names_failing_check(monkeypatch):
    calls = _capture(monkeypatch)
    monkeypatch.setattr(config, "HEARTBEAT_URL", "http://kuma/up")
    monkeypatch.setattr(config, "HEARTBEAT_FAIL_URL", "")
    healthwatch.STATE.update(status="degraded",
                             checks={"ban_actuator": {"ok": False, "detail": "x"},
                                     "db": {"ok": True}})
    heartbeat.send_once()
    assert "status=down" in calls[0]
    assert "ban_actuator" in calls[0]  # tells the monitor *what* broke


def test_degraded_prefers_dedicated_fail_url(monkeypatch):
    calls = _capture(monkeypatch)
    monkeypatch.setattr(config, "HEARTBEAT_URL", "http://kuma/up")
    monkeypatch.setattr(config, "HEARTBEAT_FAIL_URL", "http://hc-ping.com/uuid/fail")
    healthwatch.STATE.update(status="degraded", checks={"db": {"ok": False}})
    heartbeat.send_once()
    assert calls[0].startswith("http://hc-ping.com/uuid/fail")


def test_no_url_is_a_noop(monkeypatch):
    calls = _capture(monkeypatch)
    monkeypatch.setattr(config, "HEARTBEAT_URL", "")
    monkeypatch.setattr(config, "HEARTBEAT_FAIL_URL", "")
    healthwatch.STATE.update(status="ok", checks={})
    assert heartbeat.send_once() is False
    assert calls == []


def test_ping_failure_never_raises(monkeypatch):
    def boom(url, timeout=10):
        raise OSError("monitor unreachable")
    monkeypatch.setattr(heartbeat, "_get", boom)
    monkeypatch.setattr(config, "HEARTBEAT_URL", "http://kuma/up")
    healthwatch.STATE.update(status="ok", checks={})
    assert heartbeat.send_once() is False  # swallowed, not raised

"""Posture correlator — assembles the molecule, and (just as important) stays quiet
about ordinary admin chatter so it doesn't become its own alert fatigue."""
import time

import pytest

from secwatch import config, db, posture


class FakeEngine:
    def __init__(self):
        self.events = []

    def emit(self, ip, rule, severity, detail, host="", now=None, **kw):
        self.events.append({"rule": rule, "severity": severity, "detail": detail})


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "p.db")
    monkeypatch.setattr(config, "POSTURE_WINDOW_DAYS", 7)
    monkeypatch.setattr(config, "POSTURE_MIN_CATEGORIES", 2)
    monkeypatch.setattr(config, "POSTURE_MIN_EVENTS", 3)
    monkeypatch.setattr(config, "POSTURE_COOLDOWN", 86400)
    conn = db.connect()
    return conn, FakeEngine()


def _add(conn, rule, detail, ts):
    conn.execute("INSERT INTO events(ts,ip,rule,severity,host,path,ua,detail,count,alerted)"
                 " VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (ts, "-", rule, "high", "", "", "", detail, 1, 1))
    conn.commit()


def test_the_breeze_scenario_fires_one_synthesized_alert(setup):
    """The real case: 3 accounts + services + a listener over 6 days — three
    separate 'new_user' pings that nobody connected. Must become ONE alert."""
    conn, eng = setup
    now = time.time()
    _add(conn, "new_user", "system user created: 'breeze-tunnel'", now - 6 * 86400)
    _add(conn, "new_user", "system user created: 'breeze-worker'", now - 3 * 86400)
    _add(conn, "new_user", "system user created: 'breeze-access'", now - 86400)
    _add(conn, "host_systemd", "new unit breeze-relay-authorizer.service", now - 5 * 86400)
    _add(conn, "host_ports", "new listening port(s): 8443", now - 5 * 86400)

    w = posture.PostureWatcher(eng, conn)
    detail = w.check(now=now)

    assert detail is not None
    assert len(eng.events) == 1                       # ONE molecule, not five atoms
    e = eng.events[0]
    assert e["rule"] == "posture_shift" and e["severity"] == "high"
    # names the actual entities, so it's judgeable on sight
    assert "breeze-tunnel" in e["detail"] and "breeze-access" in e["detail"]
    assert "breeze-relay-authorizer.service" in e["detail"]
    assert "3 new accounts" in e["detail"]


def test_admin_chatter_never_triggers_it(setup):
    """60 traefik-config edits + 62 sudo calls = a human working, not a posture
    shift. These rules are deliberately outside the trigger set."""
    conn, eng = setup
    now = time.time()
    for i in range(60):
        _add(conn, "host_traefikcfg", f"route file changed {i}", now - i * 3600)
    for i in range(62):
        _add(conn, "sudo", f"sudo command {i}", now - i * 3600)
    for i in range(40):
        _add(conn, "docker_image", f"image pulled {i}", now - i * 3600)

    assert posture.PostureWatcher(eng, conn).check(now=now) is None
    assert eng.events == []


def test_single_category_is_not_a_molecule(setup):
    """Five new systemd units alone (a deploy) shouldn't fire — one category."""
    conn, eng = setup
    now = time.time()
    for i in range(5):
        _add(conn, "host_systemd", f"new unit worker-{i}.service", now - i * 3600)
    assert posture.PostureWatcher(eng, conn).check(now=now) is None


def test_does_not_re_fire_on_the_same_cluster(setup):
    conn, eng = setup
    now = time.time()
    _add(conn, "new_user", "system user created: 'svc-a'", now - 86400)
    _add(conn, "host_systemd", "new unit svc-a.service", now - 86400)
    _add(conn, "host_ports", "new listening port(s): 9000", now - 86400)
    w = posture.PostureWatcher(eng, conn)

    assert w.check(now=now) is not None
    assert w.check(now=now + 60) is None          # same facts → silent
    assert len(eng.events) == 1


def test_new_category_re_fires_immediately_despite_cooldown(setup):
    """A trickle respects the cooldown, but a brand-new KIND of change is urgent."""
    conn, eng = setup
    now = time.time()
    _add(conn, "new_user", "system user created: 'svc-a'", now - 86400)
    _add(conn, "host_systemd", "new unit svc-a.service", now - 86400)
    _add(conn, "host_ports", "new listening port(s): 9000", now - 86400)
    w = posture.PostureWatcher(eng, conn)
    assert w.check(now=now) is not None

    # a reverse-shell pattern = a category we hadn't seen → don't wait 24h
    _add(conn, "reverse_shell", "reverse shell pattern in pid 42", now + 120)
    assert w.check(now=now + 180) is not None
    assert len(eng.events) == 2


def test_supporting_churn_alone_stays_quiet(setup):
    """A busy dev box: containers with random names, ports opening/closing, build
    tools in /tmp. Three categories, lots of events — but nobody's ACCESS changed."""
    conn, eng = setup
    now = time.time()
    for i, name in enumerate(("trusting_wilson", "reverent_yalow", "gpuview.service")):
        _add(conn, "host_systemd", f"new unit {name}", now - i * 3600)
    _add(conn, "host_ports", "new listening port(s): 4317", now - 7200)
    _add(conn, "exec_suspicious", "pid 1 executing from a temp dir: /tmp/uv/uv", now - 3600)

    assert posture.PostureWatcher(eng, conn).check(now=now) is None
    assert eng.events == []


def test_ports_going_away_is_not_new_access_surface(setup):
    assert posture._entities("host_ports", "port(s) no longer listening: 80, 443, 6379") == []
    assert posture._entities("host_ports", "new listening port(s): 8443, 9000") == \
        ["port 8443", "port 9000"]


def test_entity_extraction_handles_odd_details(setup):
    assert posture._entities("new_user", "system user created: 'breeze-tunnel'") == ["breeze-tunnel"]
    assert posture._entities("host_systemd", "new unit foo-bar.service added") == ["foo-bar.service"]
    assert posture._entities("dropper", "") == ["dropper"]          # never raises

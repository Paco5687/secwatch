"""Regression: kernwatch must actually RECORD what it detects.

The bug this locks down: KernWatcher.run() did
    await asyncio.to_thread(poll, self.conn, self.engine)
which handed the event loop's sqlite connection to a worker thread. Every DB
write inside — record() and engine.emit() — raised

    SQLite objects created in a thread can only be used in that same thread

...and poll()'s blanket `except` swallowed it. So detection worked perfectly,
fired every 60s for days, and alerted NOBODY. The task never crashed, so the
task supervisor never noticed either. A swap_exhausted condition on the live
host was found by an external bot instead of by secwatch.

The rule: blocking work off the loop, every DB write on the loop.
"""
import asyncio
import sqlite3
import threading

from secwatch import config, db, kernwatch


class FakeEngine:
    def __init__(self, conn):
        self.conn = conn
        self.events = []

    def emit(self, ip, rule, severity, detail, host="", now=None, **kw):
        # touch the connection exactly like the real engine does, so a
        # cross-thread call raises here just as it did in production
        self.conn.execute("SELECT 1")
        self.events.append({"rule": rule, "severity": severity, "detail": detail})


def test_prepare_touches_no_database(monkeypatch, tmp_path):
    """prepare() is the half that runs in a worker thread — it must be DB-free,
    or we reintroduce the cross-thread bug."""
    monkeypatch.setattr(config, "KERNWATCH_SNAPSHOT", False)
    monkeypatch.setattr(config, "KERNWATCH_AUTOFIX", False)
    f = {"category": "swap_exhausted", "severity": "high",
         "trigger": "only 65MB swap free", "rec": "restart the offender"}

    result = {}

    def in_worker():
        # no conn is even available here — mirrors the real thread boundary
        result["out"] = kernwatch.prepare(f)

    t = threading.Thread(target=in_worker)
    t.start()
    t.join()

    action, res, detail, snap = result["out"]
    assert action == "advisory" and res == "advisory"
    assert detail == "restart the offender" and snap is None


def test_finding_detected_in_a_thread_is_still_recorded(monkeypatch, tmp_path):
    """End-to-end topology check: conn created on the main thread, blocking work
    dispatched via to_thread, DB write back on the loop. Must produce a record."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "k.db")
    monkeypatch.setattr(config, "KERNWATCH_SNAPSHOT", False)
    monkeypatch.setattr(config, "KERNWATCH_AUTOFIX", False)
    conn = db.connect()                      # bound to THIS thread, as in web.py
    engine = FakeEngine(conn)
    f = {"category": "swap_exhausted", "severity": "high",
         "trigger": "only 65MB swap free of 8191MB", "rec": "restart the offender"}

    async def body():
        # exactly what KernWatcher.run does now
        action, result, detail, snap = await asyncio.to_thread(kernwatch.prepare, f)
        kernwatch.record(conn, engine, f, action, result, detail, snap)

    asyncio.run(body())

    assert len(engine.events) == 1, "the finding was detected but never emitted"
    assert engine.events[0]["severity"] == "high"
    assert "swap" in engine.events[0]["detail"].lower()
    rows = conn.execute("SELECT trigger FROM remediations").fetchall()
    assert rows and "65MB swap free" in rows[0]["trigger"]


def test_using_the_connection_cross_thread_would_have_failed(tmp_path, monkeypatch):
    """Proves the failure mode is real, so this test file isn't theatre: the OLD
    shape (DB work inside to_thread) raises."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "k2.db")
    conn = db.connect()
    err = {}

    def worker():
        try:
            conn.execute("SELECT 1")
        except sqlite3.ProgrammingError as exc:
            err["msg"] = str(exc)

    t = threading.Thread(target=worker)
    t.start()
    t.join()
    assert "same thread" in err.get("msg", ""), \
        "expected sqlite thread-affinity error — the bug's mechanism"

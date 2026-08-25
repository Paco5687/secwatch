"""Background-task supervisor: a crashed subsystem must restart AND announce it.

The failure this prevents: `maintenance` died on a transient 'database is locked'
during a restart handoff. Nothing respawned it — so ban expiry and edge
reconciliation would have stopped silently until a human noticed.

Uses plain asyncio.run() rather than pytest-asyncio: the dev deps are deliberately
just pytest + ruff, and a supervisor test isn't worth a new CI dependency.
"""
import asyncio

import pytest

from secwatch import web

_REAL_SLEEP = asyncio.sleep


class FakeEngine:
    def __init__(self):
        self.events = []

    def emit(self, ip, rule, severity, detail, host="", **kw):
        self.events.append({"rule": rule, "severity": severity, "detail": detail})


def _no_backoff(monkeypatch):
    """Collapse the supervisor's exponential backoff so tests run instantly."""
    monkeypatch.setattr(asyncio, "sleep", lambda d: _REAL_SLEEP(0))


async def _drain(predicate, limit=200):
    for _ in range(limit):
        await _REAL_SLEEP(0)
        if predicate():
            return True
    return False


def test_crashed_task_is_restarted_and_alerts(monkeypatch):
    # threshold 1 so this exercises the alert PAYLOAD; the policy of how many
    # crashes it takes to page is covered by the transient/stuck tests below.
    _no_backoff(monkeypatch)
    monkeypatch.setattr(web, "TASK_ALERT_AFTER", 1)
    eng = FakeEngine()
    calls = []

    async def flaky():
        calls.append(1)
        if len(calls) < 3:
            raise RuntimeError("database is locked")
        await asyncio.Event().wait()       # 3rd run: settle into normal operation

    async def body():
        task = asyncio.create_task(web._supervised("maintenance", flaky, eng))
        await _drain(lambda: len(calls) >= 3)
        task.cancel()

    asyncio.run(body())

    assert len(calls) >= 3, "supervisor did not restart the crashed task"
    assert len(eng.events) >= 2, "crashes were silent — the whole point is that they aren't"
    e = eng.events[0]
    assert e["rule"] == "task_died" and e["severity"] == "high"
    assert "maintenance" in e["detail"] and "database is locked" in e["detail"]


def test_clean_return_is_not_restarted(monkeypatch):
    """A task that finishes on purpose (e.g. a disabled feature) stays finished."""
    _no_backoff(monkeypatch)
    eng = FakeEngine()
    runs = []

    async def once():
        runs.append(1)

    asyncio.run(web._supervised("oneshot", once, eng))
    assert runs == [1]
    assert eng.events == []


def test_cancellation_is_shutdown_not_a_crash():
    """Shutdown must not emit a scary 'subsystem crashed' alert."""
    eng = FakeEngine()

    async def forever():
        await asyncio.Event().wait()

    async def body():
        task = asyncio.create_task(web._supervised("host", forever, eng))
        await _REAL_SLEEP(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(body())
    assert eng.events == []


def test_alerting_failure_never_blocks_the_restart(monkeypatch):
    _no_backoff(monkeypatch)

    class BrokenEngine:
        def emit(self, *a, **kw):
            raise RuntimeError("alert pipeline is down")

    calls = []

    async def flaky():
        calls.append(1)
        if len(calls) < 2:
            raise RuntimeError("boom")
        await asyncio.Event().wait()

    async def body():
        task = asyncio.create_task(web._supervised("proc", flaky, BrokenEngine()))
        await _drain(lambda: len(calls) >= 2)
        task.cancel()

    asyncio.run(body())
    assert len(calls) >= 2, "a failing notifier must not prevent the respawn"


def test_transient_crash_does_not_page(monkeypatch):
    """The maintenance case: crashes occasionally, self-heals, does its job.

    179 CRITICAL pages in 13 days for a task that was working correctly the
    whole time. A single blip must not reach a human.
    """
    _no_backoff(monkeypatch)
    monkeypatch.setattr(web, "TASK_ALERT_AFTER", 3)
    eng = FakeEngine()
    calls = []

    async def flaky_once():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database is locked")
        await asyncio.Event().wait()

    async def body():
        task = asyncio.create_task(web._supervised("maintenance", flaky_once, eng))
        await _drain(lambda: len(calls) >= 2)
        task.cancel()

    asyncio.run(body())
    assert len(calls) >= 2, "it must still restart"
    assert eng.events == [], "one transient crash must not page"


def test_stuck_task_still_pages(monkeypatch):
    """Crash-on-restart loop = the subsystem really is down. Page."""
    _no_backoff(monkeypatch)
    monkeypatch.setattr(web, "TASK_ALERT_AFTER", 3)
    eng = FakeEngine()
    calls = []

    async def always_broken():
        calls.append(1)
        raise RuntimeError("config is wrong")

    async def body():
        task = asyncio.create_task(web._supervised("cve", always_broken, eng))
        await _drain(lambda: len(calls) >= 5)
        task.cancel()

    asyncio.run(body())
    assert eng.events, "a persistently stuck task must page"
    assert "times in a row" in eng.events[0]["detail"]
    assert eng.events[0]["severity"] == "high"


def test_healthy_run_resets_the_streak(monkeypatch):
    """Crash, run fine for a long while, crash again = two transients, not a
    streak. Without the reset these would accumulate into a false page."""
    _no_backoff(monkeypatch)
    monkeypatch.setattr(web, "TASK_ALERT_AFTER", 2)
    monkeypatch.setattr(web, "TASK_HEALTHY_SECS", 0)   # every run counts as healthy
    eng = FakeEngine()
    calls = []

    async def periodically_flaky():
        calls.append(1)
        if len(calls) <= 4:
            raise RuntimeError("database is locked")
        await asyncio.Event().wait()

    async def body():
        task = asyncio.create_task(web._supervised("maintenance", periodically_flaky, eng))
        await _drain(lambda: len(calls) >= 5)
        task.cancel()

    asyncio.run(body())
    assert len(calls) >= 5
    assert eng.events == [], "healthy runs between crashes must reset the streak"

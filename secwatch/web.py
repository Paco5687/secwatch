"""FastAPI app: JSON API + single-page dashboard, plus the background pipeline."""
import asyncio
import contextlib
import hashlib
import json
import logging
import os
import socket
import time
from pathlib import Path

import ipaddress

from fastapi import Body, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import (__version__, auth, auditwatch, authwatch, ban, cluster,
               config, cvewatch, db, detect, dockerwatch, fimwatch, fwlog, geoip,
               healthwatch, heartbeat, hostwatch, kernwatch, llm_analysis, logsources,
               metrics, notifiers, parser, posture, procwatch, tailer, threatmap, update)

log = logging.getLogger("secwatch.web")

# How many CONSECUTIVE crashes before a background task pages a human.
# 1 would page on every transient; a stuck subsystem trips this fast.
TASK_ALERT_AFTER = int(os.environ.get("SECWATCH_TASK_ALERT_AFTER", "3"))
# Ran at least this long before crashing => treat as a transient, not a
# stuck task, and reset the streak.
TASK_HEALTHY_SECS = int(os.environ.get("SECWATCH_TASK_HEALTHY_SECS", "600"))

alert_queue: asyncio.Queue = asyncio.Queue(maxsize=200)

# LLM analysis single-flight state
analysis_state = {"running": False, "last_error": None, "last_run": 0.0}


def _blocking_analysis():
    conn = db.connect()  # own connection, lives entirely on the worker thread
    try:
        return llm_analysis.run_analysis(conn)
    finally:
        conn.close()


async def run_analysis_bg(reason="manual"):
    """Kick off one analysis in the background if none is running. Returns
    immediately — the ops proxy has a 15s timeout, analyses take longer."""
    if analysis_state["running"] or not config.LLM_ANALYSIS:
        return {"started": False, "running": analysis_state["running"]}
    analysis_state["running"] = True

    async def worker():
        try:
            out = await asyncio.to_thread(_blocking_analysis)
            analysis_state["last_error"] = None
            analysis_state["last_run"] = out["ts"]
            log.info("analysis (%s): threat=%s", reason, out["threat_level"])
            if (config.THREAT_RANK.get(out["threat_level"], 1)
                    >= config.THREAT_RANK.get(config.LLM_ALERT_THREAT, 2)):
                await asyncio.to_thread(notifiers.dispatch_analysis, out)
        except Exception as exc:  # endpoint down/busy, bad response, etc.
            analysis_state["last_error"] = str(exc)[:300]
            log.error("analysis (%s) failed: %s", reason, exc)
        finally:
            analysis_state["running"] = False

    asyncio.create_task(worker())
    return {"started": True, "running": True}


def _blocking_cve_scan():
    conn = db.connect()
    try:
        engine = detect.Engine(conn, _queue_alert)  # emit-only, no ban
        return cvewatch.run_scan(conn, engine=engine)
    finally:
        conn.close()


async def cve_task():
    if not config.CVE_SCAN:
        return
    await asyncio.sleep(120)  # let the box settle after boot before a heavy scan
    while True:
        try:
            summary = await asyncio.to_thread(_blocking_cve_scan)
            if summary.get("kev"):
                log.warning("CVE scan: %d KEV-listed (actively exploited) findings",
                            summary["kev"])
        except Exception as exc:
            log.error("cve scan failed: %s", exc)
        await asyncio.sleep(config.CVE_SCAN_INTERVAL)


async def analysis_task():
    if not config.LLM_ANALYSIS:
        return
    await asyncio.sleep(90)  # let some traffic accumulate after boot
    while True:
        await run_analysis_bg("scheduled")
        await asyncio.sleep(config.LLM_ANALYSIS_INTERVAL)


async def geoip_task():
    """Keep the DB-IP Lite databases current (checked every 6h, fetched monthly).
    The first check waits a minute so short-lived test/CI instances never pull
    the ~65 MB download."""
    if not config.GEOIP_AUTO_UPDATE:
        return
    await asyncio.sleep(60)
    while True:
        await asyncio.to_thread(geoip.refresh)
        await asyncio.sleep(6 * 3600)


# A path that no real backend has, but a catch-all SPA will 200 with its shell.
_CATCHALL_PROBE = "/secwatch-catchall-probe-3f9c2a-not-a-real-path"


async def _host_is_catchall(host):
    """True if `host` returns 2xx for a guaranteed-nonexistent path (SPA shell),
    False if it 404s like a real backend, None if the check couldn't run."""
    proc = await asyncio.create_subprocess_exec(
        "curl", "-sk", "--max-time", "6", "--resolve", f"{host}:443:127.0.0.1",
        f"https://{host}{_CATCHALL_PROBE}", "-o", "/dev/null", "-w", "%{http_code}",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    try:
        code = int(out.decode().strip())
    except ValueError:
        return None
    return 200 <= code < 300


async def crowd_task():
    """Ship queued ban reports upstream and pull + apply the community blocklist
    (opt-in; a no-op unless crowd.enabled)."""
    if not config.CROWD_ENABLED or not config.CROWD_URL:
        return
    from . import crowd
    log.info("crowd intel on: %s (share=%s consume=%s)",
             config.CROWD_URL, config.CROWD_SHARE, config.CROWD_CONSUME)
    last_pull = 0.0
    while True:
        await asyncio.sleep(30)
        try:
            if config.CROWD_SHARE:
                await asyncio.to_thread(crowd.ship_outbox)
            if config.CROWD_CONSUME and time.time() - last_pull >= config.CROWD_PULL_INTERVAL:
                last_pull = time.time()
                ips = await asyncio.to_thread(crowd.fetch_blocklist)
                if ips:
                    conn = db.connect()
                    try:
                        applied = 0
                        for entry in ips:
                            ok, _ = ban.add(conn, entry["ip"], rule="community",
                                            reason=f"community blocklist "
                                                   f"({entry.get('reporters', '?')} reporters)",
                                            ttl_hours=config.CROWD_BAN_TTL_HOURS,
                                            banned_by="community")
                            applied += 1 if ok else 0
                        log.info("crowd: applied %d/%d community IPs", applied, len(ips))
                    finally:
                        conn.close()
        except Exception as exc:
            log.error("crowd task: %s", exc)


async def cluster_task():
    """P2P gossip cycle: push queued bans, converge membership, pull peer
    blocklists. No-op unless this node is a cluster peer/leaf."""
    if not config.CLUSTER_ENABLED:
        return
    log.info("cluster: role=%s, %d peer(s)", config.CLUSTER_ROLE,
             len(cluster.load_peers()))
    while True:
        await asyncio.sleep(config.CLUSTER_GOSSIP_SECS)
        try:
            await asyncio.to_thread(cluster.tick)
        except Exception as exc:
            log.error("cluster tick: %s", exc)


async def leaf_forward_task():
    """A leaf isn't queryable, so it pushes a copy of its own events to a peer so
    they appear in the cluster view. Peers use federated pull instead."""
    if not config.CLUSTER_ENABLED or config.CLUSTER_ROLE != "leaf":
        return
    last_id = await asyncio.to_thread(cluster.current_max_event_id)  # only new events
    while True:
        await asyncio.sleep(15)
        try:
            last_id = await asyncio.to_thread(cluster.push_events_since, last_id)
        except Exception as exc:
            log.error("leaf forward: %s", exc)


async def update_task():
    """If update.auto is on, periodically check the origin and self-update when
    behind. Off by default — updates should be deliberate (or fleet-pushed)."""
    if not config.UPDATE_AUTO or not update.is_git_checkout():
        return
    await asyncio.sleep(120)   # let the service settle after boot
    while True:
        try:
            st = await asyncio.to_thread(update.status, True)
            if st.get("behind"):
                log.info("auto-update: behind by %d commit(s) → updating",
                         st.get("behind_commits", 0))
                await asyncio.to_thread(update.self_update, "auto")
        except Exception as exc:
            log.error("auto-update check: %s", exc)
        await asyncio.sleep(config.UPDATE_CHECK_INTERVAL)


async def edge_silence_task(engine):
    """Alert if the Traefik access log stops advancing — proxy down, or an
    attacker who owns Traefik disabled logging to blind the monitor."""
    engine.last_log_line_ts = engine.last_log_line_ts or time.time()
    alerted = False
    while True:
        await asyncio.sleep(60)
        silent = time.time() - engine.last_log_line_ts
        if silent >= config.LOG_SILENCE_ALERT_SECS:
            if not alerted:
                engine.emit(
                    "", "edge_silent", "high",
                    f"Traefik access log silent for {int(silent // 60)} min — the "
                    f"edge proxy is down or access logging was disabled (secwatch is "
                    f"blind while this persists). Verify Traefik and its accesslog.",
                    host="traefik")
                alerted = True
        elif alerted:
            engine.emit("", "edge_recovered", "info",
                        "Traefik access log resumed after a silence.", host="traefik")
            alerted = False


async def firewall_silence_task(engine):
    """Warn when the perimeter firewall stops sending its blocks (see
    fwlog.silence_status) — the map would otherwise just go quiet."""
    await asyncio.sleep(120)              # let a (re)started feed deliver first
    alerted = False
    while True:
        try:
            s = fwlog.silence_status(engine.conn)
        except Exception:
            log.exception("firewall silence check failed")
            s = {"alert": alerted}            # keep the current state; retry next minute
        if s["alert"] and not alerted:
            engine.emit(
                "", "health_fwlog_silent", "high",
                f"No firewall blocks received for {s['silent_secs'] // 60} min "
                f"(usually ~{s['rate_per_min']:g}/min) on udp {config.FWLOG_LISTEN}. "
                f"The firewall has most likely stopped sending: pfSense's syslogd drops "
                f"a remote destination after a failed send. Restart syslogd on the "
                f"firewall (Status → Services) and check remote logging is still on.",
                host="firewall")
            alerted = True
        elif alerted and not s["alert"]:
            engine.emit("", "health_fwlog_recovered", "info",
                        "Firewall blocks are arriving again.", host="firewall")
            alerted = False
        await asyncio.sleep(60)


async def catchall_task(engine):
    """Classify hosts that served a 200 to a probe path, so probe 'hits' on
    SPA catch-all hosts are downgraded from high (alert+ban) to low (noise)."""
    while True:
        await asyncio.sleep(15)
        for host in list(engine.catchall_pending):
            engine.catchall_pending.discard(host)
            if not host:
                continue
            verdict = await _host_is_catchall(host)
            if verdict is not None:
                engine.catchall[host] = verdict
                log.info("catch-all classification: %s -> %s", host,
                         "SPA (probe-200s = noise)" if verdict else "real backend")


async def tail_task(engine, source):
    """Tail one log source (path + format) into the shared engine."""
    conn = engine.conn
    key = source["path"]
    parse = parser.parser_for(source["type"], source.get("regex", ""))
    st = engine.source_status.setdefault(key, {"records": 0, "last_ts": 0.0})
    # resume: per-source key, falling back to the legacy 'tail' key for the primary
    state = db.meta_get(conn, f"tail:{key}")
    if not state and source.get("primary"):
        state = db.meta_get(conn, "tail")
    initial = None
    if state and ":" in state:
        ino, off = state.split(":")
        initial = (int(ino), int(off))
    async for line, ino, off in tailer.follow(source["path"], initial):
        if line:
            rec = parse(line)
            if rec:
                engine.feed(rec)
                st["records"] += 1
                st["last_ts"] = time.time()
        engine.tail_states[key] = (ino, off)
        engine.maybe_flush()


def _queue_alert(event):
    try:
        alert_queue.put_nowait(event)
    except asyncio.QueueFull:
        log.warning("alert queue full, dropping alert for %s", event["ip"])


async def alert_task():
    while True:
        event = await alert_queue.get()
        await asyncio.to_thread(notifiers.dispatch, event)


async def maintenance_task(conn):
    """Periodic cleanup. Uses the MAIN LOOP'S connection, not a second one.

    Opening its own connection meant two writers against one SQLite file: the
    event loop inserts continuously (every detected event, every traffic row),
    so maintenance regularly failed to win the write lock inside the 10s busy
    timeout and died with 'database is locked' — 179 times in 13 days, each one
    a CRITICAL page for something that self-healed on the next cycle. SQLite
    serialises writes on a single connection, so sharing it removes the race
    entirely. Safe because both run on the same event-loop thread.
    """
    while True:
        await asyncio.sleep(300)
        await tailer.rotate_if_needed()
        now = time.time()
        ban.expire_and_sync(conn)
        conn.execute("DELETE FROM events WHERE ts < ?",
                     (now - config.EVENT_RETENTION_DAYS * 86400,))
        conn.execute("DELETE FROM ip_minute WHERE minute < ?",
                     (int(now // 60) - config.IP_MINUTE_RETENTION_HOURS * 60,))
        conn.execute("DELETE FROM traffic WHERE minute < ?",
                     (int(now // 60) - config.EVENT_RETENTION_DAYS * 1440,))
        conn.execute("DELETE FROM fw_events WHERE ts < ?",
                     (now - config.FWLOG_RETENTION_DAYS * 86400,))
        conn.commit()


def _watch(task: asyncio.Task):
    if task.cancelled():
        return
    exc = task.exception()
    if exc:
        log.error("background task %r died: %r", task.get_name(), exc, exc_info=exc)


async def _supervised(name, factory, engine=None):
    """Run a background task forever, restarting it if it crashes — and SAY SO.

    Without this a transient fault (e.g. 'database is locked' during a restart
    handoff) kills a task permanently: `maintenance` dying means ban expiry and
    edge reconciliation silently stop until someone notices and restarts. A
    security tool must not lose a subsystem quietly, so a crash both respawns
    (exponential backoff, capped) and emits a high-severity event that alerts.
    """
    delay = 5
    consecutive = 0
    while True:
        started = time.monotonic()
        try:
            await factory()
            log.info("background task %r finished cleanly", name)
            return                       # returned on purpose — don't respawn
        except asyncio.CancelledError:
            raise                        # shutdown, not a crash
        except Exception as exc:
            # A task that ran healthily for a while before dying is a TRANSIENT,
            # not a stuck subsystem — reset the streak so recurring blips never
            # accumulate into a page. Only crash-on-restart loops escalate.
            if time.monotonic() - started >= TASK_HEALTHY_SECS:
                consecutive = 0
                delay = 5
            consecutive += 1
            log.error("background task %r crashed (%d in a row): %r — restarting in %ds",
                      name, consecutive, exc, delay, exc_info=exc)
            # Only PAGE when a subsystem is genuinely stuck. A single transient
            # that self-heals on the next cycle is a log line: `maintenance` hit
            # a SQLite lock 179 times in 13 days, alerted CRITICAL every time,
            # and did its job correctly throughout. Alerting on self-healing
            # blips is how you teach someone to ignore the channel.
            if engine is not None and consecutive >= TASK_ALERT_AFTER:
                try:
                    engine.emit("", "task_died", "high",
                                f"secwatch subsystem '{name}' has crashed "
                                f"{consecutive} times in a row ({type(exc).__name__}: "
                                f"{str(exc)[:120]}) — it is NOT doing its job. "
                                f"Retrying every {delay}s.",
                                host="secwatch")
                except Exception:        # never let alerting failure stop the restart
                    log.exception("could not emit task_died for %r", name)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 300)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    conn = db.connect()  # shared writer connection, single event loop
    if os.environ.get("SECWATCH_TRACE_SQL"):
        _trace = open("/tmp/secwatch-sql-trace.log", "a", buffering=1)
        conn.set_trace_callback(
            lambda sql: _trace.write(f"{time.time():.3f} {sql[:120]}\n"))
    ban.expire_and_sync(conn)  # make traefik ban file match the DB at boot

    def _ban_cb(ip, rule, detail):
        ban.add(conn, ip, rule=rule, reason=detail, banned_by="auto")

    engine = detect.Engine(conn, _queue_alert, ban_cb=_ban_cb)
    app.state.engine = engine   # for the login route to emit lockout events

    def _spawn_tail(source):
        task = asyncio.create_task(tail_task(engine, source),
                                   name=f"tail:{source['name']}")
        task.add_done_callback(_watch)
        return task

    manager = logsources.Manager(engine, _spawn_tail)
    app.state.logsources = manager

    # Core always runs edge detection + web/CVE/LLM/alerting + ban. Host-level
    # collectors run here only in "all" mode; in "core" mode they come from a
    # separate agent via /api/ingest (so the core can be an isolated container).
    # Every long-lived task runs under _supervised: a crash respawns AND alerts,
    # so we can never silently lose a subsystem. Pass the FACTORY, not a coroutine.
    def spawn(name, factory):
        return asyncio.create_task(_supervised(name, factory, engine), name=name)

    tasks = [
        spawn("alerts", alert_task),
        spawn("maintenance", lambda: maintenance_task(conn)),
        spawn("analysis", analysis_task),
        spawn("cve", cve_task),
        spawn("catchall", lambda: catchall_task(engine)),
        spawn("edge_silence", lambda: edge_silence_task(engine)),
        spawn("health", healthwatch.HealthWatcher(engine, conn).run),
        spawn("crowd", crowd_task),
        spawn("cluster", cluster_task),
        spawn("cluster_leaf", leaf_forward_task),
        spawn("update", update_task),
        spawn("geoip", geoip_task),
    ]
    if config.FWLOG_ENABLED:  # perimeter firewall syslog → threat map (observation only)
        tasks.append(spawn("firewall_log", lambda: fwlog.run(conn)))
        if config.FWLOG_SILENCE_MINUTES:
            tasks.append(spawn("firewall_silence", lambda: firewall_silence_task(engine)))
    if config.POSTURE_ENABLED:
        tasks.append(spawn("posture", posture.PostureWatcher(engine, conn).run))
    if config.HEARTBEAT_URL:  # dead-man's-switch — only if the user configured a monitor
        tasks.append(spawn("heartbeat", heartbeat.Heartbeat().run))
    if config.MODE == "all":
        tasks += [
            spawn("auth", authwatch.AuthWatcher(engine, conn).run),
            spawn("host", hostwatch.HostWatcher(engine, conn).run),
            spawn("docker", dockerwatch.DockerWatcher(engine, conn).run),
            spawn("fim", fimwatch.FimWatcher(engine, conn).run),
            spawn("proc", procwatch.ProcWatcher(engine, conn).run),
            spawn("audit", auditwatch.AuditWatcher(engine, conn).run),
            spawn("kernwatch", kernwatch.KernWatcher(engine, conn).run),
        ]
    else:
        log.info("mode=%s — host collectors expected from a separate agent",
                 config.MODE)
    for t in tasks:
        t.add_done_callback(_watch)
    # one tail task per configured log source (proxy + internal apps + …),
    # tracked by the manager so the dashboard can add/remove sources live
    for src in config.LOG_SOURCES:
        manager.register(src["path"], _spawn_tail(src))
    log.info("tailing %d log source(s): %s", len(config.LOG_SOURCES),
             ", ".join(f"{s['name']}({s['type']})" for s in config.LOG_SOURCES))
    yield
    for t in tasks + list(manager.tasks.values()):
        t.cancel()
    await asyncio.gather(*tasks, *manager.tasks.values(), return_exceptions=True)
    conn.close()


app = FastAPI(title="secwatch", lifespan=lifespan)

# ---- standalone auth (only active when config.AUTH_ENABLED) --------------
_AUTH_OPEN_PATHS = {"/healthz", "/login", "/auth/login", "/auth/logout",
                    "/favicon.ico", "/install.sh",  # install.sh is enrollment-token-gated
                    "/metrics"}  # /metrics does its own gating (token / loopback / open-LAN)
# Inter-node cluster RPCs — self-authenticate via HMAC, so they bypass the
# dashboard login gate. Management endpoints are deliberately NOT here.
_CLUSTER_HMAC_PATHS = {"/api/cluster/ping", "/api/cluster/join", "/api/cluster/roster",
                       "/api/cluster/ban", "/api/cluster/blocklist",
                       "/api/cluster/event", "/api/cluster/query",
                       "/api/cluster/update", "/api/cluster/update-poll"}
_login_fails = {}   # ip -> [fail_count, locked_until]


def _trust_nets():
    nets = []
    for c in config.AUTH_TRUST_PROXY_FROM:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            pass
    return nets


_TRUST_NETS = _trust_nets()


def _source_trusted(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in _TRUST_NETS)


@app.middleware("http")
async def _auth_gate(request: Request, call_next):
    if not config.AUTH_ENABLED:
        return await call_next(request)
    path = request.url.path
    # inter-node cluster RPCs authenticate via HMAC (shared secret), not the
    # dashboard login. The cluster *management* endpoints (config/setup/reveal/
    # peers/overview) are NOT here — they require normal dashboard auth.
    if path in _AUTH_OPEN_PATHS or path in _CLUSTER_HMAC_PATHS:
        return await call_next(request)
    # a fronting proxy that already authenticated the user (e.g. localhost)
    if _source_trusted(request.client.host if request.client else ""):
        return await call_next(request)
    token = request.cookies.get(auth.COOKIE_NAME, "")
    if token and auth.verify_token(token):
        return await call_next(request)
    # unauthenticated: API → 401, browser → login page
    if path.startswith("/api/"):
        return Response('{"detail":"authentication required"}', status_code=401,
                        media_type="application/json")
    return RedirectResponse("/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_form():
    if not config.AUTH_ENABLED:
        return RedirectResponse("/", status_code=303)
    return auth.login_page()


@app.post("/auth/login")
def do_login(request: Request, username: str = Form(""), password: str = Form("")):
    ip = request.client.host if request.client else "?"
    now = time.time()
    fails = _login_fails.get(ip, [0, 0])
    if fails[1] > now:
        return HTMLResponse(auth.login_page("Too many attempts — locked out briefly."),
                            status_code=429)
    ok = (username == config.AUTH_USERNAME and config.AUTH_PASSWORD_HASH
          and auth.verify_password(password, config.AUTH_PASSWORD_HASH))
    if not ok:
        fails[0] += 1
        if fails[0] >= config.AUTH_MAX_FAILS:
            fails[1] = now + config.AUTH_LOCKOUT_SECS
            fails[0] = 0
            eng = getattr(app.state, "engine", None)
            if eng:
                eng.emit(ip, "dashboard_bruteforce", "high",
                         f"{config.AUTH_MAX_FAILS} failed secwatch dashboard logins "
                         f"— locked out {config.AUTH_LOCKOUT_SECS}s", host="secwatch")
        _login_fails[ip] = fails
        return HTMLResponse(auth.login_page("Invalid username or password."),
                            status_code=401)
    _login_fails.pop(ip, None)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(auth.COOKIE_NAME, auth.make_token(username), httponly=True,
                    samesite="lax", max_age=config.AUTH_SESSION_TTL,
                    secure=request.url.scheme == "https")
    return resp


@app.post("/auth/logout")
def do_logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(auth.COOKIE_NAME)
    return resp


@app.get("/api/summary")
def summary(hours: int = Query(24, ge=1, le=336)):
    conn = db.connect(readonly=True)
    try:
        now = time.time()
        since_min = int(now // 60) - hours * 60
        since_ts = now - hours * 3600

        totals = conn.execute(
            "SELECT COALESCE(SUM(requests),0) r, COALESCE(SUM(s4xx),0) e4, "
            "COALESCE(SUM(s5xx),0) e5 FROM traffic WHERE minute >= ?",
            (since_min,),
        ).fetchone()
        uniq = conn.execute(
            "SELECT COUNT(DISTINCT ip) c FROM ip_minute WHERE minute >= ?",
            (since_min,),
        ).fetchone()["c"]
        sev = {r["severity"]: r["c"] for r in conn.execute(
            "SELECT severity, COUNT(*) c FROM events WHERE ts >= ? GROUP BY severity",
            (since_ts,),
        )}
        # bucket size scales with the window so the chart stays ~96 bars
        bucket = max(1, (hours * 60) // 96)
        series = [
            {"t": r["b"] * bucket * 60, "r": r["r"], "e": r["e"]}
            for r in conn.execute(
                "SELECT minute/? b, SUM(requests) r, SUM(s4xx)+SUM(s5xx) e "
                "FROM traffic WHERE minute >= ? GROUP BY b ORDER BY b",
                (bucket, since_min),
            )
        ]
        top_ips = [dict(r) for r in conn.execute(
            "SELECT ip, SUM(requests) requests, SUM(s4xx) s4xx FROM ip_minute "
            "WHERE minute >= ? GROUP BY ip ORDER BY requests DESC LIMIT 10",
            (since_min,),
        )]
        offenders = [dict(r) for r in conn.execute(
            "SELECT ip, COUNT(*) events, MAX(severity='high') has_high, "
            "GROUP_CONCAT(DISTINCT rule) rules FROM events "
            "WHERE ts >= ? AND severity != 'info' "
            "GROUP BY ip ORDER BY has_high DESC, events DESC LIMIT 10",
            (since_ts,),
        )]
        return {
            "hours": hours, "bucket_minutes": bucket, "requests": totals["r"],
            "errors4xx": totals["e4"], "errors5xx": totals["e5"],
            "unique_ips": uniq, "severities": sev, "series": series,
            "top_ips": top_ips, "offenders": offenders, "generated": now,
            "auth": config.AUTH_ENABLED,
        }
    finally:
        conn.close()


def _rule_category(rule):
    """Bucket a rule into a dashboard category: edge / host / files / cve / system.
    Unknown rules (custom endpoint_rules) are access-log based → edge."""
    r = rule or ""
    if r in ("webshell_dropped", "ransomware_canary") or r.startswith("fim"):
        return "files"
    if r.startswith("cve"):
        return "cve"
    if r.startswith("health") or r == "task_died":
        return "system"          # secwatch's own subsystems, not the host's
    if r.startswith("kern_"):
        return "system"          # kernwatch: kernel faults and hang precursors (memory,
                                 # swap, disk, lockups), which used to fall through to edge
    if (r.startswith(("ssh", "host_", "docker_", "egress", "exec_", "proc",
                      "audit", "persist"))
            or r in ("sudo", "new_user", "priv_group", "unit_failed",
                     "posture_shift", "dropper", "reverse_shell")):
        return "host"
    return "edge"


@app.get("/api/events")
def events(hours: int = Query(24, ge=1, le=336),
           severity: str = Query("", pattern="^(|info|low|medium|high)$"),
           ip: str = Query(""), rule: str = Query(""), q: str = Query(""),
           cat: str = Query(""), device: str = Query(""),
           limit: int = Query(200, ge=1, le=1000)):
    conn = db.connect(readonly=True)
    try:
        sql = "SELECT * FROM events WHERE ts >= ?"
        params = [time.time() - hours * 3600]
        if severity:
            sql += " AND severity = ?"
            params.append(severity)
        if ip:
            sql += " AND ip = ?"
            params.append(ip)
        if rule:
            sql += " AND rule = ?"
            params.append(rule)
        if device:
            sql += " AND device = ?"
            params.append(device)
        if q:
            sql += " AND (path LIKE ? OR detail LIKE ? OR host LIKE ? OR rule LIKE ?)"
            params += [f"%{q}%"] * 4
        sql += " ORDER BY ts DESC LIMIT ?"
        # category is derived from rule names in python, so over-fetch then trim
        cats = {c.strip() for c in cat.split(",") if c.strip()}
        params.append(limit * 5 if cats else limit)
        rows = [dict(r) for r in conn.execute(sql, params)]
        if cats:
            rows = [r for r in rows if _rule_category(r["rule"]) in cats][:limit]
        return {"events": rows}
    finally:
        conn.close()


@app.get("/api/bans")
def list_bans():
    conn = db.connect(readonly=True)
    try:
        return {"bans": ban.active(conn), "autoban": config.AUTOBAN}
    finally:
        conn.close()


@app.post("/api/ban")
def ban_ip(payload: dict = Body(...)):
    ip = str(payload.get("ip", "")).strip()
    ttl = float(payload.get("ttl_hours") or config.BAN_TTL_HOURS)
    conn = db.connect()
    try:
        ok, msg = ban.add(conn, ip, rule="manual",
                          reason=str(payload.get("reason", ""))[:300],
                          ttl_hours=ttl, banned_by="manual")
        return {"ok": ok, "message": msg}
    finally:
        conn.close()


@app.post("/api/unban")
def unban_ip(payload: dict = Body(...)):
    ip = str(payload.get("ip", "")).strip()
    conn = db.connect()
    try:
        ok = ban.remove(conn, ip)
        result = {"ok": ok}
        if payload.get("allowlist"):   # unban AND never-ban it again
            from . import allowlist
            aok, amsg = allowlist.add(ip)
            result["allowlisted"] = aok
            result["message"] = f"unbanned + allowlisted ({amsg})" if aok else amsg
        return result
    finally:
        conn.close()


@app.get("/api/allowlist")
def get_allowlist():
    from . import allowlist
    return {"entries": allowlist.load()}


@app.get("/api/remediations")
def get_remediations(limit: int = Query(100, ge=1, le=500)):
    """kernwatch self-heal audit log — what it saw, did, and whether it resolved."""
    conn = db.connect(readonly=True)
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM remediations ORDER BY ts DESC LIMIT ?", (limit,))]
        return {"remediations": rows, "autofix": config.KERNWATCH_AUTOFIX,
                "snapshot": config.KERNWATCH_SNAPSHOT, "enabled": config.KERNWATCH_ENABLED}
    finally:
        conn.close()


@app.post("/api/remediations/snapshot")
async def take_snapshot():
    """Capture a forensic host snapshot on demand."""
    path = await asyncio.to_thread(kernwatch.capture_snapshot, "manual (dashboard)")
    return {"ok": bool(path), "path": path}


@app.get("/api/mutes")
def get_mutes():
    from . import mutes
    return {"mutes": mutes.load()}


@app.post("/api/mute")
def edit_mute(payload: dict = Body(...)):
    """Create/remove an alert mute from an event row. {rule, field, value, action}."""
    from . import mutes
    rule, field, value = (payload.get("rule"), payload.get("field", "*"),
                          payload.get("value", ""))
    if payload.get("action") == "remove":
        mutes.remove(rule, field, value)
        return {"ok": True, "mutes": mutes.load()}
    ok, msg = mutes.add(rule, field, value)
    return {"ok": ok, "message": msg, "mutes": mutes.load()}


@app.post("/api/allowlist")
def edit_allowlist(payload: dict = Body(...)):
    """Add or remove an allowlist entry. {entry, action: add|remove}."""
    from . import allowlist
    entry = str(payload.get("entry", "")).strip()
    if payload.get("action") == "remove":
        allowlist.remove(entry)
        return {"ok": True, "entries": allowlist.load()}
    ok, msg = allowlist.add(entry)
    return {"ok": ok, "message": msg, "entries": allowlist.load()}


@app.get("/api/logsources")
def list_logsources():
    mgr = getattr(app.state, "logsources", None)
    if mgr is None:
        return {"sources": [], "types": sorted(logsources.VALID_TYPES)}
    return {"sources": mgr.status(), "types": sorted(logsources.VALID_TYPES)}


@app.post("/api/logsources")
async def add_logsource(payload: dict = Body(...)):
    # async so mgr.add() runs on the event loop (it spawns a tail task)
    mgr = getattr(app.state, "logsources", None)
    if mgr is None:
        return {"ok": False, "message": "not ready"}
    ok, msg = mgr.add(str(payload.get("name", "")), str(payload.get("path", "")),
                      str(payload.get("type", "traefik")),
                      str(payload.get("regex", "")))
    return {"ok": ok, "message": msg}


@app.post("/api/logsources/scan")
async def scan_logsources():
    """Auto-discover watchable access logs on the host (review queue)."""
    cands = await asyncio.to_thread(logsources.scan)
    return {"candidates": cands}


@app.post("/api/logsources/remove")
async def remove_logsource(payload: dict = Body(...)):
    mgr = getattr(app.state, "logsources", None)
    if mgr is None:
        return {"ok": False, "message": "not ready"}
    ok, msg = mgr.remove(str(payload.get("path", "")))
    return {"ok": ok, "message": msg}


@app.get("/api/vulnerabilities")
def vulnerabilities():
    conn = db.connect(readonly=True)
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT cve,image,pkg,installed,fixed,severity,in_kev,title,last_seen "
            "FROM vulnerabilities ORDER BY in_kev DESC, "
            "CASE severity WHEN 'CRITICAL' THEN 0 ELSE 1 END, cve LIMIT 500")]
        totals = conn.execute(
            "SELECT COUNT(*) total, COALESCE(SUM(in_kev), 0) kev FROM vulnerabilities"
        ).fetchone()
        by_image = [dict(r) for r in conn.execute(
            "SELECT image, COUNT(*) findings, "
            "SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END) critical, "
            "COALESCE(SUM(in_kev), 0) kev FROM vulnerabilities GROUP BY image "
            "ORDER BY kev DESC, critical DESC, findings DESC"
        )]
        return {"vulnerabilities": rows, "total": totals["total"],
                "kev": totals["kev"], "by_image": by_image}
    finally:
        conn.close()


@app.get("/api/analysis/latest")
def analysis_latest():
    conn = db.connect(readonly=True)
    try:
        row = conn.execute(
            "SELECT ts, hours, threat_level, headline, json FROM analyses "
            "ORDER BY ts DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    out = {
        "running": analysis_state["running"],
        "last_error": analysis_state["last_error"],
        "enabled": config.LLM_ANALYSIS,
    }
    if row:
        out.update({
            "ts": row["ts"], "hours": row["hours"],
            "threat_level": row["threat_level"], "headline": row["headline"],
            "result": json.loads(row["json"]),
        })
    return out


@app.post("/api/analysis/run")
async def analysis_run():
    return await run_analysis_bg("manual")


@app.post("/api/ingest")
async def ingest(request: Request, payload: dict = Body(...)):
    """Receive an event from a host agent (agent→core split). Token-gated."""
    if not config.INGEST_TOKEN:
        return Response('{"detail":"ingest disabled"}', status_code=403,
                        media_type="application/json")
    if request.headers.get("x-secwatch-token", "") != config.INGEST_TOKEN:
        return Response('{"detail":"forbidden"}', status_code=403,
                        media_type="application/json")
    eng = getattr(app.state, "engine", None)
    if eng is None:
        return Response('{"detail":"not ready"}', status_code=503,
                        media_type="application/json")
    rec = {"host": payload.get("host", ""), "path": payload.get("path", ""),
           "ua": payload.get("ua", ""),
           "device": payload.get("device") or "agent"}   # which box reported it
    eng._event(payload.get("ts") or time.time(), payload.get("ip", "-"),
               payload["rule"], payload.get("severity", "info"), rec,
               payload.get("detail", ""), count=payload.get("count", 1))
    eng.maybe_flush(force=True)
    return {"ok": True}


# ---- Settings page (Common + safe scope) --------------------------------
# Schema drives the UI. type: bool|int|float|text|secret|list|select.
# live=True → hot-swapped on save; live=False → needs a restart to take effect.
# readonly=True → shown for reference but edited only in secwatch.yaml.
SETTINGS_SCHEMA = [
    {"title": "Detection & bans", "fields": [
        {"key": "ban.enabled", "label": "Auto-ban hostile IPs", "type": "bool", "live": True,
         "help": "Master switch for enforcing bans at the proxy/firewall."},
        {"key": "thresholds.secret_probe_ban", "label": "Instant-ban secret-file probes",
         "type": "bool", "live": True, "help": "Ban on first /.env, /.git, … probe."},
        {"key": "thresholds.rate_limit", "label": "Flood: requests/min per IP", "type": "int", "live": True},
        {"key": "thresholds.scan_4xx_limit", "label": "Scan: 4xx/min per IP", "type": "int", "live": True},
        {"key": "thresholds.bot_min_reqs", "label": "Bot volume: reqs in window", "type": "int", "live": True},
        {"key": "thresholds.stuff_limit", "label": "Credential-stuffing threshold", "type": "int", "live": True},
    ]},
    {"title": "Alerting", "fields": [
        {"key": "alerting.discord_webhook_url", "label": "Discord webhook URL", "type": "secret", "live": True,
         "help": "Where high-severity alerts are pushed. Stored encrypted."},
        {"key": "alerting.min_severity", "label": "Minimum severity to alert", "type": "select", "live": True,
         "options": ["info", "low", "medium", "high"]},
        {"key": "alerting.quiet_rules", "label": "Quiet rules (ban+log, no alert)", "type": "list", "live": True,
         "help": "Routine scanner noise. Comma-separated rule names."},
        {"key": "alerting.quiet_except_private", "label": "…but still alert from internal IPs",
         "type": "bool", "live": True},
    ]},
    {"title": "LLM analysis", "fields": [
        {"key": "llm.enabled", "label": "Enable scheduled LLM analysis", "type": "bool", "live": False,
         "help": "Turning the scheduled loop on/off needs a restart."},
        {"key": "llm.base_url", "label": "Endpoint base URL", "type": "text", "live": True,
         "help": "Any OpenAI-compatible /chat/completions endpoint."},
        {"key": "llm.model", "label": "Model", "type": "text", "live": True},
        {"key": "llm.api_key", "label": "API key (hosted providers)", "type": "secret", "live": True,
         "help": "Sent as Bearer token. Stored encrypted. Blank for local runners."},
        {"key": "llm.json_mode", "label": "Request JSON mode (response_format)", "type": "bool", "live": True,
         "help": "Turn off if your provider 400s on it."},
        {"key": "llm.temperature", "label": "Temperature", "type": "float", "live": True},
        {"key": "llm.max_tokens", "label": "Max tokens", "type": "int", "live": True},
        {"key": "llm.alert_threat", "label": "Alert at threat level ≥", "type": "select", "live": True,
         "options": ["low", "guarded", "elevated", "high", "critical"]},
    ]},
    {"title": "Vulnerability scanning", "fields": [
        {"key": "cve.enabled", "label": "Enable image CVE scanning", "type": "bool", "live": False,
         "help": "Needs Docker. Toggling the scan loop needs a restart."},
        {"key": "cve.severities", "label": "Severities to report", "type": "text", "live": True},
    ]},
    {"title": "Security-critical (edit in secwatch.yaml)", "readonly": True, "fields": [
        {"key": "network.trusted_nets", "label": "Trusted networks", "type": "list", "readonly": True},
        {"key": "ban.actuator", "label": "Ban actuator", "type": "text", "readonly": True},
        {"key": "auth.enabled", "label": "Dashboard login", "type": "bool", "readonly": True},
        {"key": "mode", "label": "Deployment mode", "type": "text", "readonly": True},
    ]},
]

# dotted key -> current live value (secrets excluded — never returned)
_SETTING_VALUE = {
    "ban.enabled": lambda: config.AUTOBAN,
    "thresholds.secret_probe_ban": lambda: config.SECRET_PROBE_BAN,
    "thresholds.rate_limit": lambda: config.RATE_LIMIT,
    "thresholds.scan_4xx_limit": lambda: config.SCAN_4XX_LIMIT,
    "thresholds.bot_min_reqs": lambda: config.BOT_MIN_REQS,
    "thresholds.stuff_limit": lambda: config.STUFF_LIMIT,
    "alerting.min_severity": lambda: config.ALERT_MIN_SEVERITY,
    "alerting.quiet_rules": lambda: sorted(config.ALERT_QUIET_RULES),
    "alerting.quiet_except_private": lambda: config.ALERT_QUIET_EXCEPT_PRIVATE,
    "llm.enabled": lambda: config.LLM_ANALYSIS,
    "llm.base_url": lambda: config.LLM_BASE_URL,
    "llm.model": lambda: config.LLM_MODEL,
    "llm.json_mode": lambda: config.LLM_JSON_MODE,
    "llm.temperature": lambda: config.LLM_TEMPERATURE,
    "llm.max_tokens": lambda: config.LLM_MAX_TOKENS,
    "llm.alert_threat": lambda: config.LLM_ALERT_THREAT,
    "cve.enabled": lambda: config.CVE_SCAN,
    "cve.severities": lambda: config.CVE_SEVERITIES,
    "network.trusted_nets": lambda: config.TRUSTED_NETS,
    "ban.actuator": lambda: config.BAN_ACTUATOR,
    "auth.enabled": lambda: config.AUTH_ENABLED,
    "mode": lambda: config.MODE,
}
_EDITABLE_FIELDS = {f["key"]: f for sec in SETTINGS_SCHEMA if not sec.get("readonly")
                    for f in sec["fields"] if not f.get("readonly")}


def _coerce_setting(field, value):
    """Validate + coerce an incoming value to the field's type. Raises ValueError."""
    t = field["type"]
    if t == "bool":
        return bool(value)
    if t == "int":
        return int(value)
    if t == "float":
        return float(value)
    if t == "select":
        v = str(value)
        if v not in field["options"]:
            raise ValueError(f"must be one of {field['options']}")
        return v
    if t == "list":
        if isinstance(value, list):
            return [str(x).strip() for x in value if str(x).strip()]
        return [x.strip() for x in str(value).split(",") if x.strip()]
    # text / secret
    return str(value)


@app.get("/api/settings")
def get_settings():
    from . import settings as st
    secret_set = st.secret_status()
    sections = []
    for sec in SETTINGS_SCHEMA:
        fields = []
        for f in sec["fields"]:
            item = {k: f[k] for k in ("key", "label", "type", "help", "options", "live")
                    if k in f}
            item["readonly"] = bool(sec.get("readonly") or f.get("readonly"))
            if f["type"] == "secret":
                item["is_set"] = secret_set.get(f["key"], False)   # value never sent
            else:
                getter = _SETTING_VALUE.get(f["key"])
                item["value"] = getter() if getter else None
            fields.append(item)
        sections.append({"title": sec["title"], "readonly": bool(sec.get("readonly")),
                         "fields": fields})
    return {"sections": sections, "crypto_available": st.crypto_available()}


@app.post("/api/settings")
def save_settings(payload: dict = Body(...)):
    from . import settings as st
    updates = payload.get("updates")
    if not isinstance(updates, dict) or not updates:
        return {"ok": False, "message": "no updates provided"}
    coerced = {}
    for key, raw in updates.items():
        field = _EDITABLE_FIELDS.get(key)
        if field is None:                       # not an editable key → reject
            return {"ok": False, "message": f"'{key}' is not an editable setting"}
        try:
            coerced[key] = _coerce_setting(field, raw)
        except (ValueError, TypeError) as exc:
            return {"ok": False, "message": f"{field['label']}: {exc}"}
    try:
        for key, val in coerced.items():
            st.set_value(key, val)
    except RuntimeError as exc:                  # e.g. crypto missing for a secret
        return {"ok": False, "message": str(exc)}
    config.reload_live()
    restart = sorted(k for k in coerced if k not in config.SETTING_LIVE_KEYS)
    return {"ok": True, "applied_live": [k for k in coerced if k in config.SETTING_LIVE_KEYS],
            "restart_required": restart,
            "message": ("Saved." if not restart else
                        "Saved — restart secwatch to apply: " + ", ".join(restart))}


@app.get("/api/uiconfig")
def uiconfig():
    """Boot config for the SPA (mutation header, features, version)."""
    return {
        "version": __version__,
        "mut_header": config.PROXY_MUTATION_HEADER,
        "auth": config.AUTH_ENABLED,
        "llm": config.LLM_ANALYSIS,
        "cve": config.CVE_SCAN,
        "crowd": config.CROWD_ENABLED,
        "audit": config.AUDIT_ENABLED,
        "cluster": config.CLUSTER_ENABLED,
        "cluster_role": config.CLUSTER_ROLE,
        "mode": config.MODE,
        "ban_actuator": config.BAN_ACTUATOR,
        "autoban": config.AUTOBAN,
        "sources": len(config.LOG_SOURCES),
        "firewall_log": config.FWLOG_ENABLED,
        "update_available": healthwatch.STATE.get("update_available", False),
    }


@app.get("/api/overview")
def overview(hours: int = Query(24, ge=1, le=336)):
    """Category roll-up + threat level for the Overview status board."""
    conn = db.connect(readonly=True)
    try:
        now = time.time()
        since = now - hours * 3600
        cats = {k: {"count": 0, "high": 0, "medium": 0, "low": 0, "top": "",
                    "handled": 0, "unhandled": 0, "top_unhandled": ""}
                for k in ("edge", "host", "files", "cve", "system")}
        top_rule = {}
        for r in conn.execute(
                "SELECT rule, severity, COUNT(*) c FROM events "
                "WHERE ts >= ? AND severity != 'info' GROUP BY rule, severity",
                (since,)):
            c = cats[_rule_category(r["rule"])]
            c["count"] += r["c"]
            c[r["severity"]] = c.get(r["severity"], 0) + r["c"]
            key = _rule_category(r["rule"])
            top_rule.setdefault(key, {})
            top_rule[key][r["rule"]] = top_rule[key].get(r["rule"], 0) + r["c"]
        for k, rules in top_rule.items():
            cats[k]["top"] = max(rules, key=rules.get)

        # Severity must mean "this needs YOU", not "a lot happened". A probe that
        # was detected, banned and blocked is a DEFENCE SUCCESS — painting the tile
        # red for it trains you to ignore the one time it isn't. So split high
        # events into handled (source IP is currently banned, or the rule is one
        # the operator declared routine via alerting.quiet_rules) vs unhandled.
        unhandled_top = {}
        for r in conn.execute(
                "SELECT rule, "
                "  SUM(CASE WHEN ip IN (SELECT ip FROM bans WHERE expires > ?) "
                "           THEN 1 ELSE 0 END) handled, "
                "  COUNT(*) total "
                "FROM events WHERE ts >= ? AND severity = 'high' GROUP BY rule",
                (now, since)):
            cat = cats[_rule_category(r["rule"])]
            handled = r["handled"]
            if r["rule"] in config.ALERT_QUIET_RULES:
                handled = r["total"]           # operator: "this is routine, don't page me"
            cat["handled"] += handled
            rest = r["total"] - handled
            if rest > 0:
                cat["unhandled"] += rest
                unhandled_top.setdefault(_rule_category(r["rule"]), {})
                unhandled_top[_rule_category(r["rule"])][r["rule"]] = rest
        for k, rules in unhandled_top.items():
            cats[k]["top_unhandled"] = max(rules, key=rules.get)
        bans_n = conn.execute("SELECT COUNT(*) c FROM bans WHERE expires > ?",
                              (now,)).fetchone()["c"]
        kev = conn.execute(
            "SELECT COUNT(*) c FROM vulnerabilities WHERE in_kev = 1").fetchone()["c"]
        recent = [dict(r) for r in conn.execute(
            "SELECT ts, ip, rule, severity FROM events WHERE ts >= ? AND "
            "severity != 'info' ORDER BY ts DESC LIMIT 8", (since,))]
        # threat level: recent LLM verdict if available, else derived from events
        threat = {"level": "low", "headline": "", "source": "derived"}
        row = conn.execute("SELECT ts, threat_level, headline FROM analyses "
                           "ORDER BY ts DESC LIMIT 1").fetchone()
        if row and now - row["ts"] < 24 * 3600:
            threat = {"level": row["threat_level"], "headline": row["headline"],
                      "source": "analysis", "ts": row["ts"]}
        else:
            highs = sum(c["high"] for c in cats.values())
            meds = sum(c["medium"] for c in cats.values())
            if highs:
                threat = {"level": "elevated", "source": "derived",
                          "headline": f"{highs} high-severity event"
                                      f"{'s' if highs > 1 else ''} in the last "
                                      f"{hours}h — review Events."}
            elif meds:
                threat = {"level": "guarded", "source": "derived",
                          "headline": f"{meds} medium-severity event"
                                      f"{'s' if meds > 1 else ''} in the last "
                                      f"{hours}h; nothing high."}
            else:
                threat["headline"] = "No notable security events in the window."
        return {"hours": hours, "categories": cats, "threat": threat,
                "bans": bans_n, "kev": kev,
                "health_ok": healthwatch.STATE.get("status") in ("ok", "starting"),
                "recent": recent}
    finally:
        conn.close()


@app.get("/api/threatmap")
async def threat_map(window: str = Query("24h", pattern="^(live|1h|24h)$")):
    """Home-page threat map: attacking sources (firewall blocks, IDS alerts, edge
    detections) with locations, top countries/ports, a live feed and a
    fixed-rule threat level. Read-only."""
    def _build():
        conn = db.connect(readonly=True)
        try:
            return threatmap.build(conn, window,
                                   is_edge_rule=lambda r: _rule_category(r) == "edge")
        finally:
            conn.close()
    return await asyncio.to_thread(_build)


@app.get("/api/ipinfo")
async def ipinfo(ip: str = Query(..., min_length=3, max_length=64)):
    """Everything we know about one IP — the drill-down dossier."""
    def _lookup():
        conn = db.connect(readonly=True)
        try:
            now = time.time()
            since_min = int(now // 60) - 24 * 60
            mins = conn.execute(
                "SELECT minute, requests, s4xx FROM ip_minute "
                "WHERE ip = ? AND minute >= ? ORDER BY minute",
                (ip, since_min)).fetchall()
            # 15-minute buckets for the sparkline
            buckets = {}
            req = err = 0
            for m in mins:
                b = m["minute"] // 15
                cur = buckets.setdefault(b, [0, 0])
                cur[0] += m["requests"]; cur[1] += m["s4xx"]
                req += m["requests"]; err += m["s4xx"]
            series = [{"t": b * 900, "r": v[0], "e": v[1]}
                      for b, v in sorted(buckets.items())]
            evs = [dict(r) for r in conn.execute(
                "SELECT ts, rule, severity, host, path, detail, count "
                "FROM events WHERE ip = ? ORDER BY ts DESC LIMIT 60", (ip,))]
            brow = conn.execute(
                "SELECT * FROM bans WHERE ip = ? AND expires > ?",
                (ip, now)).fetchone()
            last = max([m["minute"] * 60 for m in mins[-1:]] +
                       [e["ts"] for e in evs[:1]] + [0])
            from . import allowlist
            ban_row = dict(brow) if brow else None
            ban_source = None
            if ban_row:
                bb = ban_row.get("banned_by", "") or "auto"
                ban_source = ("this node" if bb in ("auto", "manual")
                              else "cluster peer " + bb[len("cluster:"):] if bb.startswith("cluster:")
                              else "community blocklist" if bb == "community" else bb)
            return {"ip": ip, "hours": 24, "requests": req, "s4xx": err,
                    "series": series, "events": evs, "ban": ban_row,
                    "ban_source": ban_source, "allowlisted": allowlist.matches(ip),
                    "trusted": detect.is_trusted(ip), "last_seen": last,
                    "firewall": threatmap.ip_detail(conn, ip, now)}
        finally:
            conn.close()

    out = await asyncio.to_thread(_lookup)
    try:
        host, _, _ = await asyncio.wait_for(
            asyncio.to_thread(socket.gethostbyaddr, ip), timeout=1.5)
        out["rdns"] = host
    except (OSError, asyncio.TimeoutError):
        out["rdns"] = ""
    return out


async def _cluster_auth(request: Request):
    """Verify an inter-node cluster request (HMAC over the raw body). Returns
    (payload, None) on success or (None, error_Response)."""
    if not cluster.secret():
        return None, Response('{"detail":"cluster not initialized"}', status_code=403,
                              media_type="application/json")
    body = await request.body()
    if not cluster.verify(request.headers.get("x-secwatch-cluster-ts", ""),
                          request.headers.get("x-secwatch-cluster-sig", ""), body):
        return None, Response('{"detail":"bad cluster signature"}', status_code=403,
                              media_type="application/json")
    try:
        return (json.loads(body or b"{}"), None)
    except ValueError:
        return {}, None


@app.post("/api/cluster/ping")
async def cluster_ping(request: Request):
    payload, err = await _cluster_auth(request)
    if err:
        return err
    return {"ok": True, "node": cluster.node_identity(), "version": __version__}


@app.post("/api/cluster/join")
async def cluster_join(request: Request):
    payload, err = await _cluster_auth(request)
    if err:
        return err
    node = payload.get("node") or {}
    if node.get("name"):
        cluster.add_peer(node["name"], node.get("url", ""), node.get("role", "peer"))
        log.info("cluster: node %r (%s) joined", node["name"], node.get("role"))
    # hand back our identity + roster so the joiner learns the rest of the cluster
    return {"node": cluster.node_identity(),
            "peers": [{"name": p["name"], "url": p.get("url", ""),
                       "role": p.get("role", "peer")} for p in cluster.load_peers()]}


@app.post("/api/cluster/roster")
async def cluster_roster(request: Request):
    payload, err = await _cluster_auth(request)
    if err:
        return err
    cluster.merge_roster(payload.get("peers"))
    return {"node": cluster.node_identity(),
            "peers": [{"name": p["name"], "url": p.get("url", ""),
                       "role": p.get("role", "peer")} for p in cluster.load_peers()]}


@app.post("/api/cluster/ban")
async def cluster_ban(request: Request):
    """Receive pushed bans from a peer and enforce them locally (record-only —
    ban.add refuses trusted/exempt IPs, so a poisoned entry can't hit a legit IP)."""
    payload, err = await _cluster_auth(request)
    if err:
        return err
    conn = db.connect()
    try:
        n = cluster._apply_remote_bans(conn, payload.get("bans", []),
                                       request.headers.get("x-secwatch-node", "peer"))
    finally:
        conn.close()
    return {"ok": True, "applied": n}


@app.post("/api/cluster/blocklist")
async def cluster_blocklist(request: Request):
    """Serve this node's active bans so a peer (or firewalled leaf) can pull them."""
    _, err = await _cluster_auth(request)
    if err:
        return err
    conn = db.connect(readonly=True)
    try:
        return {"bans": cluster.local_blocklist(conn)}
    finally:
        conn.close()


@app.post("/api/cluster/event")
async def cluster_event(request: Request):
    """Receive a leaf's already-handled events for the cluster view (record-only)."""
    payload, err = await _cluster_auth(request)
    if err:
        return err
    eng = getattr(app.state, "engine", None)
    origin = request.headers.get("x-secwatch-node", "peer")
    # refresh this leaf's roster entry (esp. its version) so the fleet view is current
    ident = payload.get("node") or {}
    if ident.get("name"):
        cluster.add_peer(ident["name"], ident.get("url", ""),
                         ident.get("role", "leaf"), ident.get("version"))
    if eng is not None:
        for e in payload.get("events", []):
            rec = {"host": e.get("host", ""), "path": e.get("path", ""),
                   "ua": e.get("ua", ""), "device": e.get("device") or origin}
            eng._event(e.get("ts") or time.time(), e.get("ip", "-"),
                       e.get("rule", "event"), e.get("severity", "info"), rec,
                       e.get("detail", ""), count=e.get("count", 1), record_only=True)
        eng.maybe_flush(force=True)
    return {"ok": True}


@app.post("/api/cluster/query")
async def cluster_query(request: Request):
    """A peer's own stats for the federated cluster view (roster + activity)."""
    _, err = await _cluster_auth(request)
    if err:
        return err
    return _node_stats()


@app.post("/api/cluster/update")
async def cluster_update_push(request: Request):
    """A peer pushed a fleet-update campaign. Re-broadcast + apply (git pull +
    restart) if we accept remote updates and haven't applied it yet."""
    payload, err = await _cluster_auth(request)
    if err:
        return err
    await asyncio.to_thread(cluster.receive_update_campaign,
                            payload.get("ts"), payload.get("by", ""),
                            payload.get("to_version", ""))
    return {"ok": True, "node": config.CLUSTER_NAME}


@app.post("/api/cluster/update-poll")
async def cluster_update_poll(request: Request):
    """Serve the current fleet-update campaign so a leaf (unreachable) can pull it."""
    _, err = await _cluster_auth(request)
    if err:
        return err
    return cluster.current_campaign()


def _node_stats():
    conn = db.connect(readonly=True)
    try:
        now = time.time()
        since = now - 24 * 3600
        ev = conn.execute("SELECT COUNT(*) c, SUM(CASE WHEN severity='high' THEN 1 "
                          "ELSE 0 END) h FROM events WHERE ts >= ?", (since,)).fetchone()
        bans = conn.execute("SELECT COUNT(*) c FROM bans WHERE expires > ?",
                            (now,)).fetchone()["c"]
        self_row = conn.execute("SELECT last_seen FROM devices WHERE is_self=1 "
                                "ORDER BY last_seen DESC LIMIT 1").fetchone()
        return {"node": cluster.node_identity(), "version": __version__,
                "events_24h": ev["c"] or 0, "high_24h": ev["h"] or 0, "bans": bans,
                "last_seen": self_row["last_seen"] if self_row else now}
    finally:
        conn.close()


@app.get("/api/cluster/overview")
async def cluster_overview():
    """Dashboard-facing (not HMAC): assemble the whole cluster from this node's
    view by fanning out to reachable peers. Works from ANY peer."""
    if not config.CLUSTER_ENABLED:
        return {"enabled": False, "role": config.CLUSTER_ROLE}
    nodes = [dict(_node_stats(), self=True, online=True)]
    peers = cluster.queryable_peers()

    async def _q(p):
        try:
            r = await asyncio.to_thread(cluster.peer_request, p["url"], "/api/cluster/query", {})
            return dict(r, self=False, online=True,
                        version=r.get("version") or r.get("node", {}).get("version"))
        except Exception as e:
            return {"node": {"name": p["name"], "role": p.get("role", "peer"),
                             "url": p.get("url", "")}, "online": False, "self": False,
                    "events_24h": 0, "high_24h": 0, "bans": 0,
                    "version": p.get("version"),   # last known, from roster
                    "error": str(e)[:140]}         # why we couldn't reach it
    nodes += await asyncio.gather(*[_q(p) for p in peers])
    # leaves aren't queryable — list them from the roster so they're visible
    seen = {n["node"]["name"] for n in nodes}
    for p in cluster.load_peers():
        if p.get("role") == "leaf" and p["name"] not in seen:
            nodes.append({"node": {"name": p["name"], "role": "leaf", "url": ""},
                          "online": None, "self": False, "events_24h": 0,
                          "high_24h": 0, "bans": 0, "note": "leaf (push-only)",
                          "version": p.get("version")})   # last known, from roster

    def _vkey(v):
        parts = (v or "0").split(".")
        return tuple(int(x) if x.isdigit() else 0 for x in (parts + ["0", "0", "0"])[:3])
    known = [n.get("version") for n in nodes if n.get("version")]
    latest = max(known, key=_vkey) if known else __version__
    return {"enabled": True, "role": config.CLUSTER_ROLE, "self": config.CLUSTER_NAME,
            "latest_version": latest, "nodes": nodes}


def _ensure_cluster_tasks():
    """Spawn the cluster gossip + leaf tasks live (so enabling a cluster from the
    UI needs no restart). Idempotent."""
    if not config.CLUSTER_ENABLED:
        return
    handles = getattr(app.state, "cluster_handles", {})
    for name, coro in (("cluster", cluster_task), ("cluster_leaf", leaf_forward_task)):
        t = handles.get(name)
        if t is None or t.done():
            nt = asyncio.create_task(coro(), name=name)
            nt.add_done_callback(_watch)
            handles[name] = nt
    app.state.cluster_handles = handles


@app.get("/api/cluster/config")
def cluster_config():
    return {"name": config.CLUSTER_NAME, "role": config.CLUSTER_ROLE,
            "url": config.CLUSTER_URL, "enabled": config.CLUSTER_ENABLED,
            "secret_set": bool(cluster.secret()),
            "gossip_secs": config.CLUSTER_GOSSIP_SECS,
            "peers": [{"name": p["name"], "url": p.get("url", ""),
                       "role": p.get("role", "peer")} for p in cluster.load_peers()]}


@app.post("/api/cluster/setup")
async def cluster_setup(payload: dict = Body(...)):
    # async so _ensure_cluster_tasks() can spawn gossip tasks on the event loop
    """In-app cluster setup — no CLI. action: create | join | leave | role."""
    from . import settings as st
    action = payload.get("action")
    role = payload.get("role")
    if role in ("standalone", "peer", "leaf"):
        st.set_value("cluster.role", role)
    if payload.get("url") is not None:
        st.set_value("cluster.url", str(payload["url"]).strip())
    config.reload_live()   # so node_identity reflects the new role/url before we act

    if action == "create":
        secret = cluster.init_cluster()
        _ensure_cluster_tasks()
        return {"ok": True, "secret": secret,
                "message": "Cluster created. Copy the secret to the nodes that will join."}
    if action == "join":
        ok, msg = await asyncio.to_thread(cluster.join, payload.get("peer_url"),
                                          payload.get("secret"))
        config.reload_live()
        if ok:
            _ensure_cluster_tasks()
        return {"ok": ok, "message": msg}
    if action == "leave":
        cluster.leave_cluster()
        st.set_value("cluster.role", "standalone")
        config.reload_live()
        return {"ok": True, "message": "Left the cluster (now standalone)."}
    if action == "role":
        _ensure_cluster_tasks()
        return {"ok": True, "message": "Saved."}
    return {"ok": False, "message": "unknown action"}


@app.post("/api/cluster/enroll")
def cluster_enroll(payload: dict = Body(...)):
    """Mint a single-use enrollment token and return the 'add device' one-liner."""
    if not config.CLUSTER_ENABLED or not cluster.secret():
        return {"ok": False, "message": "Form a cluster on this node first."}
    if config.CLUSTER_ROLE == "leaf":
        return {"ok": False, "message": "A leaf can't seed enrollment (other nodes "
                "can't reach it) — do this from a peer."}
    if not config.CLUSTER_URL:
        return {"ok": False, "message": "Couldn't determine this node's URL — set "
                "cluster.url in secwatch.yaml."}
    role = payload.get("role") if payload.get("role") in ("peer", "leaf") else "peer"
    tok, expires = cluster.mint_enroll_token(role)
    cmd = f'curl -fsSL "{config.CLUSTER_URL.rstrip("/")}/install.sh?token={tok}" | sudo sh'
    return {"ok": True, "command": cmd, "role": role, "expires": expires,
            "ttl_min": round(config.CLUSTER_ENROLL_TTL / 60)}


@app.get("/install.sh")
def install_sh(request: Request, token: str = Query("")):
    """Serve the enrollment installer (token-gated; NOT dashboard-authed — the new
    box has no session). The token is single-use and short-lived."""
    v = cluster.consume_enroll_token(token)
    if v is None:
        return Response("# invalid or expired enrollment token\n", status_code=403,
                        media_type="text/plain")
    client = request.client.host if request.client else "?"
    log.warning("cluster enrollment: serving installer to %s as role=%s", client, v["role"])
    return Response(cluster.install_script(v["role"]),
                    media_type="text/x-shellscript")


@app.post("/api/cluster/reveal")
def cluster_reveal():
    """Return the shared secret so the admin can add more nodes (dashboard-authed)."""
    return {"secret": cluster.secret().decode() if cluster.secret() else ""}


@app.post("/api/cluster/peer/remove")
def cluster_peer_remove(payload: dict = Body(...)):
    cluster.remove_peer(str(payload.get("name", "")))
    return {"ok": True}


# ---- self-update -------------------------------------------------------------

@app.get("/api/update/status")
async def update_status(fetch: bool = Query(True)):
    """Current vs available version for this node (contacts origin if fetch=1),
    plus whether this node can push a fleet update and any pending campaign."""
    st = await asyncio.to_thread(update.status, fetch)
    st["cluster_role"] = config.CLUSTER_ROLE
    st["can_push_fleet"] = (config.CLUSTER_ENABLED and config.CLUSTER_ROLE == "peer"
                            and bool(cluster.queryable_peers()))
    st["peer_count"] = len(cluster.queryable_peers())
    st["campaign"] = cluster.current_campaign() if config.CLUSTER_ENABLED else None
    return st


@app.post("/api/update/self")
async def update_self():
    """Update THIS node now (git pull + restart)."""
    ok, msg = await asyncio.to_thread(update.self_update, "manual")
    return {"ok": ok, "message": msg}


def _metrics_authorized(request: Request) -> bool:
    """Allow a scrape if: a valid bearer token, OR the request is from loopback, OR
    the dashboard runs open (no auth) on a trusted LAN anyway."""
    if config.METRICS_TOKEN:
        if request.headers.get("authorization", "") == f"Bearer {config.METRICS_TOKEN}":
            return True
    host = request.client.host if request.client else ""
    if host in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return True
    return not config.AUTH_ENABLED


@app.get("/metrics")
async def metrics_endpoint(request: Request):
    """Prometheus scrape endpoint (see config.metrics.*)."""
    if not config.METRICS_ENABLED:
        return Response("# metrics disabled\n", status_code=404, media_type="text/plain")
    if not _metrics_authorized(request):
        return Response("# unauthorized (set metrics.token and scrape with a Bearer "
                        "header, or scrape from loopback)\n", status_code=401,
                        media_type="text/plain")
    conn = db.connect(readonly=True)
    try:
        body = metrics.render(conn)
    finally:
        conn.close()
    return Response(body, media_type="text/plain; version=0.0.4; charset=utf-8")


@app.post("/api/alert/test")
async def alert_test(payload: dict = Body(default=None)):
    """Send a test alert. With {target:{...}} test that one; otherwise test every
    currently-configured target. Powers the Settings 'Send test alert' button."""
    tgt = (payload or {}).get("target")
    if tgt:
        ok, msg = await asyncio.to_thread(notifiers.test_target, tgt)
        return {"ok": ok, "results": [{"type": tgt.get("type"), "ok": ok, "msg": msg}]}
    results = []
    for t in notifiers._targets():
        ok, msg = await asyncio.to_thread(notifiers.test_target, t)
        results.append({"type": t.get("type", "?"), "ok": ok, "msg": msg})
    return {"ok": bool(results) and all(r["ok"] for r in results), "results": results,
            "message": "" if results else "no alert targets configured"}


@app.post("/api/update/fleet")
async def update_fleet():
    """From a peer: push an update campaign to the rest of the cluster. Reachable
    peers apply immediately; leaves apply on their next cycle (within a gossip
    interval). This node isn't touched — use 'Update this node' for that."""
    if not config.CLUSTER_ENABLED or config.CLUSTER_ROLE != "peer":
        return {"ok": False, "message": "Only a cluster peer can push a fleet update."}
    reached = await asyncio.to_thread(cluster.request_fleet_update,
                                      config.CLUSTER_NAME, __version__)
    leaves = [p["name"] for p in cluster.load_peers() if p.get("role") == "leaf"]
    note = ""
    if leaves:
        note = (f" {len(leaves)} leaf node(s) ({', '.join(leaves)}) will pull the "
                f"update within ~{config.CLUSTER_GOSSIP_SECS}s.")
    return {"ok": True, "reached": reached,
            "message": (f"Fleet update sent. Pushed to {len(reached)} peer(s)"
                        f"{': ' + ', '.join(reached) if reached else ''}.{note}")}


@app.get("/api/devices")
def devices(hours: int = Query(24, ge=1, le=336)):
    """Fleet roster: this core + any reporting agents, with liveness + activity."""
    conn = db.connect(readonly=True)
    try:
        now = time.time()
        since = now - hours * 3600
        counts = {r["device"]: r for r in conn.execute(
            "SELECT device, COUNT(*) events, "
            "SUM(CASE WHEN severity='high' THEN 1 ELSE 0 END) highs "
            "FROM events WHERE ts >= ? AND device IS NOT NULL GROUP BY device",
            (since,))}
        rows = []
        for r in conn.execute("SELECT * FROM devices ORDER BY is_self DESC, device"):
            c = counts.get(r["device"])
            rows.append({
                "device": r["device"], "is_self": bool(r["is_self"]),
                "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                "online": (now - r["last_seen"]) < 600,   # reported within 10 min
                "events": c["events"] if c else 0,
                "highs": (c["highs"] or 0) if c else 0,
            })
        return {"devices": rows, "count": len(rows), "self": config.DEVICE}
    finally:
        conn.close()


@app.get("/api/health")
def api_health():
    return healthwatch.STATE


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/api/selftest/firedrill")
async def selftest_firedrill():
    """Fire-drill: exercise the real detect → enforce → restore chain end-to-end
    with a synthetic TEST-NET ban and report each stage. Powers the 'Run fire
    drill' button. Safe by construction — see selftest.py."""
    from . import selftest
    conn = db.connect()
    try:
        return await asyncio.to_thread(selftest.run_firedrill, conn)
    finally:
        conn.close()


# ---- static SPA (secwatch/static/) ---------------------------------------
_STATIC_DIR = Path(__file__).resolve().parent / "static"
# Stamped at import so asset URLs (?v=) bust browser caches. The version alone
# missed changes deployed between releases, so the stamp adds a hash of the files.
_ASSET_V = __version__ + "-" + hashlib.sha256(b"".join(
    p.read_bytes() for p in sorted(_STATIC_DIR.iterdir()) if p.is_file())).hexdigest()[:8]
_INDEX_HTML = ((_STATIC_DIR / "index.html").read_text()
               .replace("__ASSET_V__", _ASSET_V).replace("__V__", __version__))


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(_INDEX_HTML, headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

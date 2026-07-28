"""Posture correlator — assemble the molecule, not just the atoms.

secwatch is good at ATTACK events: external, high-volume, individually actionable
(detect → ban). It is structurally bad at POSTURE events: a new system account, a
new service, a new listening port. Each one is low-volume and individually
unremarkable, so it lands as one more line in the stream — but *together* they can
mean "a remote-access platform was installed on this host this week."

That is a real failure mode, observed: three `new_user` events three days apart,
each correctly detected and alerted, none of them saying the thing that mattered.

So this watcher periodically steps back and looks at the last N days of posture
events as a SET. When enough distinct CATEGORIES change together (identity +
services + access surface...), it emits ONE synthesized high-severity event naming
the actual entities. Deterministic — no LLM — because this is a trust feature.

Anti-noise, or we'd just invent a new kind of alert fatigue:
  * Only identity/service/access/persistence rules count. High-volume admin chatter
    (`sudo`, `host_traefikcfg`, `docker_image`, `unit_failed`) is deliberately NOT
    a trigger — on a box you actively work on, those fire constantly.
  * Requires ≥2 distinct categories, so "I restarted some units" never trips it.
  * Fires once per cluster; re-fires only when genuinely NEW changes appear, and
    never more often than the cooldown unless a brand-new CATEGORY shows up.
"""
import json
import logging
import re
import time

from . import config, db

log = logging.getLogger("secwatch.posture")

# Rules that describe what the host IS / who can reach it.
CATEGORIES = {
    "accounts":    ("new_user", "host_uid0"),
    "persistence": ("host_shellrc", "host_boothook", "cron", "host_ldpreload",
                    "host_suid"),
    "services":    ("host_systemd", "docker_new"),
    "access":      ("host_ports",),
    "execution":   ("dropper", "reverse_shell", "exec_suspicious", "exec_deleted"),
}
_RULE_CAT = {r: c for c, rules in CATEGORIES.items() for r in rules}

# PRIMARY categories answer "did WHO-can-do-what change?" — rare, and the reason
# the Breeze install mattered. SUPPORTING categories (services/ports/execution)
# churn constantly on a box you actively develop on: containers come and go with
# random names, ports open and close, build tools run from /tmp. Validated against
# 14 days of real data, supporting-only clusters were ~100% routine work.
#
# So: a cluster must include at least one PRIMARY change to fire. "I deployed ten
# services" stays quiet; "a new account appeared AND services changed" does not.
PRIMARY = ("accounts", "persistence")

_LABEL = {"accounts": "account", "services": "service", "access": "listening port",
          "persistence": "persistence change", "execution": "suspicious execution"}

_META_KEY = "posture_reported"


def _entities(rule, detail):
    """The thing(s) that changed, for a readable summary. Returns a list (a single
    event can name several ports). Empty list = nothing posture-relevant here."""
    d = detail or ""
    if rule == "host_ports":
        # Only NEW listeners widen the access surface; a port going away doesn't.
        m = re.search(r"new listening port\(s\):\s*([\d,\s]+)", d)
        return [f"port {p.strip()}" for p in m.group(1).split(",") if p.strip()] if m else []
    m = re.search(r"'([^']+)'", d)            # e.g. system user created: 'breeze-tunnel'
    if m:
        return [m.group(1)]
    m = re.search(r"\b([\w.@-]+\.(?:service|timer|socket))\b", d)   # systemd units
    if m:
        return [m.group(1)]
    return [d[:60].strip() or rule]


def collect(conn, now=None, window_days=None):
    """Posture events inside the window, grouped by category. Pure read."""
    now = now or time.time()
    window = (window_days or config.POSTURE_WINDOW_DAYS) * 86400
    rules = tuple(_RULE_CAT)
    qs = ",".join("?" * len(rules))
    rows = conn.execute(
        f"SELECT ts,rule,detail FROM events WHERE ts>? AND rule IN ({qs}) ORDER BY ts",
        (now - window, *rules),
    ).fetchall()
    groups, keys = {}, set()
    for r in rows:
        cat = _RULE_CAT[r["rule"]]
        for ent in _entities(r["rule"], r["detail"]):
            groups.setdefault(cat, [])
            if ent not in groups[cat]:
                groups[cat].append(ent)
            keys.add(f"{cat}:{ent}")
    return groups, keys


def summarize(groups, window_days):
    """One human sentence naming what changed — the molecule, not the atoms.

    PRIMARY categories lead (they're why this fired); supporting detail is capped
    hard, because an unreadable wall of text is just a fancier way to be ignored.
    """
    parts = []
    for cat in PRIMARY + tuple(c for c in _LABEL if c not in PRIMARY):
        ents = groups.get(cat)
        if not ents:
            continue
        cap = 5 if cat in PRIMARY else 3
        label = _LABEL[cat] + ("s" if len(ents) != 1 else "")
        shown = ", ".join(ents[:cap]) + (f" +{len(ents) - cap} more" if len(ents) > cap else "")
        parts.append(f"{len(ents)} new {label} ({shown})")
    return (f"Host posture changed in the last {window_days}d: " + "; ".join(parts)
            + ". Review whether this was you.")


class PostureWatcher:
    def __init__(self, engine, conn):
        self.engine = engine
        self.conn = conn

    async def run(self):
        import asyncio
        log.info("posture correlator: %dd window, needs >=%d categories",
                 config.POSTURE_WINDOW_DAYS, config.POSTURE_MIN_CATEGORIES)
        while True:
            try:
                self.check()
            except Exception:
                log.exception("posture check failed")
            await asyncio.sleep(config.POSTURE_INTERVAL)

    def _state(self):
        try:
            return json.loads(db.meta_get(self.conn, _META_KEY) or "{}")
        except ValueError:
            return {}

    def check(self, now=None):
        """Emit at most one synthesized event. Returns the detail string if it
        fired, else None."""
        now = now or time.time()
        groups, keys = collect(self.conn, now=now)
        # A cluster only counts if WHO-can-do-what changed (see PRIMARY). Service
        # and port churn alone is a developer at work, not a posture shift.
        if not any(c in groups for c in PRIMARY):
            return None
        if (len(groups) < config.POSTURE_MIN_CATEGORIES
                or len(keys) < config.POSTURE_MIN_EVENTS):
            return None

        st = self._state()
        seen = set(st.get("keys", []))
        new_keys = keys - seen
        if not new_keys:
            return None                      # nothing new since we last reported
        # Re-fire early only if a whole new CATEGORY appeared; otherwise respect
        # the cooldown so a trickle of changes can't become its own noise source.
        new_cat = {k.split(":", 1)[0] for k in new_keys} - {k.split(":", 1)[0] for k in seen}
        if not new_cat and now - st.get("ts", 0) < config.POSTURE_COOLDOWN:
            return None

        detail = summarize(groups, config.POSTURE_WINDOW_DAYS)
        self.engine.emit("", "posture_shift", "high", detail, host="posture", now=now)
        db.meta_set(self.conn, _META_KEY,
                    json.dumps({"ts": now, "keys": sorted(keys)}))
        log.info("posture shift reported: %s", detail[:120])
        return detail

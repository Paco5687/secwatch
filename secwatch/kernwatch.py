"""kernwatch — host hang/crash early-warning + self-heal.

Watches for anything that tends to precede an unresponsive hang:
  • kernel-log fault classes (IOMMU/DMA, MCE/EDAC, soft/hard lockups, rcu stalls,
    OOM, storage/nvme/ata errors, PCIe AER, thermal, NIC hangs, oops/BUG), and
  • resource precursors (root fs near-full, RAM exhaustion, runaway load, a pile of
    stuck uninterruptible-I/O processes, dangerous temps).

A hard freeze can't be repaired live, so the highest-value action is capturing a
FORENSIC SNAPSHOT the instant a precursor appears — turning the usual "it hung and
left no logs" into a file you can read. On top of that:
  • SAFE remediations (disk cleanup, restart failed units) — OPT-IN (kernwatch.autofix),
  • ADVISORY recommendations for hardware faults nothing can fix live (e.g. IOMMU →
    "update kernel/BIOS or try iommu=pt").

Every detection + action is written to the `remediations` audit table (and emitted as
a secwatch event), including a re-check of whether it actually resolved the condition.
"""
import logging
import os
import re
import shutil
import subprocess
import time

from . import config

log = logging.getLogger("secwatch.kernwatch")

# (compiled regex, category, severity, advisory-recommendation)
_S = lambda p: re.compile(p, re.I)  # noqa: E731
SIGNATURES = [
    (_S(r"AMD-Vi.*(timed out|completion-wait)|DMAR.*fault|IO_PAGE_FAULT|iommu.*fault"),
     "iommu", "high", "IOMMU/DMA fault — update the kernel & BIOS/AGESA; if it recurs try 'iommu=pt' (or 'amd_iommu=off' if no VFIO passthrough)."),
    (_S(r"\bmce:|\[Hardware Error\]|machine check|EDAC.*(UE|CE|error)|mce_|uncorrected.*(memory|cpu|cache) error"),
     "mce", "high", "CPU/memory machine-check — run memtest86+; check RAM seating/XMP and BIOS. Uncorrected errors mean failing hardware."),
    (_S(r"soft lockup|hard lockup|hung task|rcu.*(stall|self-detected)|watchdog:.*BUG|blocked for more than \d+ seconds"),
     "lockup", "high", "CPU/task lockup — often a driver or I/O stall; capture the snapshot's D-state list and dmesg."),
    (_S(r"kernel BUG|general protection fault|\bOops\b|kernel panic|scheduling while atomic|BUG: unable to handle"),
     "oops", "high", "Kernel bug/oops — note the call trace; usually a driver. A newer kernel often fixes it."),
    (_S(r"Out of memory:.*Killed process|oom-kill|invoked oom-killer"),
     "oom", "high", "Out-of-memory kill — a process ballooned. Find the culprit in the snapshot; add memory limits or restart it."),
    (_S(r"I/O error|EXT4-fs error|Aborting journal|remounting.*read-only|nvme.*(timeout|reset|controller is down|not ready)|ata\d+.*(failed|exception|hard resetting)|task abort"),
     "storage", "high", "Storage/filesystem error — check SMART (smartctl), cabling/power; a failing NVMe/SSD can hang the whole box."),
    (_S(r"PCIe Bus Error|AER:.*(Uncorrected|Corrected)|pcieport.*error|link is down"),
     "pcie", "medium", "PCIe error — reseat the card; try 'pcie_aspm=off' (already set here) and a BIOS update."),
    (_S(r"thermal.*(critical|shutdown)|temperature above threshold|Package temperature above|Core temperature above"),
     "thermal", "high", "Thermal event — check cooling/fans/paste and airflow immediately; sustained heat forces shutdowns."),
    (_S(r"Detected Hardware Unit Hang|NETDEV WATCHDOG|tx hang|transmit queue.*timed out|nic.*reset"),
     "network", "medium", "NIC hang — update the network driver/firmware; a wedged NIC can stall the network stack."),
    (_S(r"page allocation failure|cannot allocate memory|fork.*Cannot allocate"),
     "memory", "medium", "Memory allocation failure — memory fragmentation/pressure; watch for an impending OOM."),
]

# ---- circuit breakers (module state) -------------------------------------
_last_action = {}     # action -> last-run ts (min interval between same action)
_seen_kernel = set()  # dedup kernel-line hashes within a run
_last_snapshot = 0.0
_last_swapin = None   # (ts, pswpin) at the previous poll, for the swap-in rate
_swap_noted = None    # severity swap_exhausted was reported at this episode, if any


def _run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)


# ---- kernel-log reading (cursor-based, only new lines) -------------------

def _kernel_lines():
    cur = str(config.KERNWATCH_CURSOR)
    if not os.path.exists(cur):
        _run(["journalctl", "-k", "-n", "0", "--cursor-file", cur])   # seed at 'now'
        return []
    rc, out, _ = _run(["journalctl", "-k", "-o", "short-iso", "-q", "--cursor-file", cur])
    return [ln for ln in out.splitlines() if ln.strip()] if rc == 0 else []


def scan_kernel():
    """New kernel-log fault findings since the last poll."""
    findings = []
    for ln in _kernel_lines():
        msg = ln.split(": ", 1)[-1]
        for rx, cat, sev, rec in SIGNATURES:
            if rx.search(msg):
                h = hash((cat, msg[:120]))
                if h in _seen_kernel:
                    break
                _seen_kernel.add(h)
                findings.append({"category": cat, "severity": sev,
                                 "trigger": msg[:280], "rec": rec})
                break
    return findings


# ---- resource precursors -------------------------------------------------

def _meminfo():
    d = {}
    try:
        for ln in open("/proc/meminfo"):
            k, _, v = ln.partition(":")
            d[k] = int(v.split()[0])   # kB
    except OSError:
        pass
    return d


def _dstate_count():
    n = 0
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                st = open(f"/proc/{pid}/stat").read().split(") ", 1)[1][0]
                if st == "D":
                    n += 1
            except (OSError, IndexError):
                continue
    except OSError:
        pass
    return n


def _psi(kind="memory"):
    """Pressure Stall Information — the metric that actually predicts a thrash
    freeze. `some` = at least one task stalled; `full` = EVERY task stalled (the
    box is effectively frozen). Empty dict if the kernel lacks PSI."""
    out = {}
    try:
        for ln in open(f"/proc/pressure/{kind}"):
            parts = ln.split()
            scope = parts[0]                      # 'some' | 'full'
            for p in parts[1:]:
                k, _, v = p.partition("=")
                try:
                    out[f"{scope}_{k}"] = float(v)
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def _swap_top(n=5):
    """Processes holding the most swap — turns 'swap is full' into 'THIS is why'."""
    procs = []
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                kb = 0
                for ln in open(f"/proc/{pid}/status"):
                    if ln.startswith("VmSwap:"):
                        kb = int(ln.split()[1])
                        break
                if kb < 51200:                    # ignore anything under 50 MB
                    continue
                comm = open(f"/proc/{pid}/comm").read().strip()
                procs.append((kb, comm, pid))
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        return ""
    procs.sort(reverse=True)
    return ", ".join(f"{c}[{p}] {kb // 1024}MB" for kb, c, p in procs[:n])


def _swap_on_disk_mb():
    """MB of swap in use on disk (files and partitions) — the slow kind, where a
    swap-in storm hurts. zram is compressed RAM and is left out."""
    used = 0
    try:
        for ln in open("/proc/swaps").readlines()[1:]:
            p = ln.split()
            if len(p) >= 4 and "zram" not in p[0]:
                used += int(p[3])                 # kB
    except (OSError, ValueError):
        return 0
    return used // 1024


_PAGE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096


def _swapin_mb_s(now=None):
    """Swap-in rate (MB/s) since the previous call: how fast swapped pages are
    being read back. None on the first call or if /proc/vmstat is unreadable."""
    global _last_swapin
    now = now or time.time()
    pages = None
    try:
        for ln in open("/proc/vmstat"):
            if ln.startswith("pswpin "):
                pages = int(ln.split()[1])
                break
    except (OSError, ValueError, IndexError):
        pass
    if pages is None:
        return None
    prev, _last_swapin = _last_swapin, (now, pages)
    if prev is None or now <= prev[0] or pages < prev[1]:
        return None
    return (pages - prev[1]) * _PAGE / 1048576 / (now - prev[0])


def _check_swap(mi):
    """swap_exhausted: out of swap headroom, reported ONCE per episode.

    Full swap is a state, not an event. The first cut re-reported it every poll:
    on this host 24GB of swap sat full for two weeks while nothing read it back
    (swap-in ~0, PSI 0), and it fired 5,151 times in 30 days, each with a
    forensic snapshot. Its advice, "add MemoryMax=", was also backwards: that
    caps RAM, and the kernel enforces it by swapping the unit out.

    Now it reports once when headroom runs out and re-arms only after headroom
    is back above twice the floor. The swap-in rate sets the severity: pages
    being read back from a full swap are worth a snapshot (high), idle pages
    parked there are not (medium). An idle episode that turns busy escalates
    once to high. The freeze itself is mem_stall's job (PSI).
    """
    global _swap_noted
    swapin = _swapin_mb_s()                  # sample every poll to keep the rate current
    total = mi.get("SwapTotal", 0)
    free_mb = mi.get("SwapFree", 0) // 1024
    floor = config.KERNWATCH_SWAP_FREE_MB
    if not total or free_mb > 2 * floor:
        _swap_noted = None                   # headroom is back: re-arm
        return None
    if free_mb > floor or swapin is None:
        return None
    hot = swapin >= config.KERNWATCH_SWAPIN_MB_S
    sev = "high" if hot else "medium"
    if _swap_noted in (sev, "high"):         # already said this (or worse) this episode
        return None
    _swap_noted = sev
    disk_mb = _swap_on_disk_mb()
    if hot:
        head = (f"Swap is full and pages are being read back from it ({swapin:.1f} MB/s)"
                + (f"; with {disk_mb}MB on disk, that is how a swap-thrash freeze starts"
                   if disk_mb else "")
                + ". Watch for a mem_stall alert.")
    else:
        head = ("Swap is full, but nothing is reading it back: it is idle memory parked "
                "in swap, not a freeze risk by itself. kernwatch reports again if pages "
                "start coming back; mem_stall is the alert that means trouble.")
    return {
        "category": "swap_exhausted", "severity": sev,
        "trigger": (f"only {free_mb}MB swap free of {total // 1024}MB (<= {floor}MB), "
                    + (f"{disk_mb}MB of it on disk" if disk_mb else "none of it on disk")
                    + f"; swap-in {swapin:.1f} MB/s"),
        "rec": (head + " Top swap holders: " + (_swap_top() or "n/a")
                + ". To free swap, restart the largest holder (its swapped pages are dropped)"
                " or reboot. To stop a service refilling it, set systemd MemorySwapMax= on it;"
                " MemoryMax=/MemoryHigh= limit RAM and push the excess INTO swap.")}


def _max_temp():
    hi = 0.0
    try:
        base = "/sys/class/thermal"
        for z in os.listdir(base):
            if z.startswith("thermal_zone"):
                try:
                    t = int(open(f"{base}/{z}/temp").read().strip()) / 1000.0
                    hi = max(hi, t)
                except (OSError, ValueError):
                    continue
    except OSError:
        pass
    return hi


def check_resources():
    findings = []
    du = shutil.disk_usage("/")
    disk_pct = round(du.used / du.total * 100)
    if disk_pct >= config.KERNWATCH_DISK_PCT:
        findings.append({"category": "disk_full", "severity": "high",
                         "trigger": f"root fs {disk_pct}% used (>= {config.KERNWATCH_DISK_PCT}%)",
                         "rec": "Free space: journald vacuum, apt clean, prune docker, rotate/trim large logs.",
                         "fix": "disk_cleanup"})
    mi = _meminfo()
    if mi.get("MemTotal"):
        avail_pct = round(mi.get("MemAvailable", 0) / mi["MemTotal"] * 100)
        if avail_pct <= config.KERNWATCH_MEM_AVAIL_PCT:
            findings.append({"category": "mem_pressure", "severity": "high",
                             "trigger": f"only {avail_pct}% RAM available (<= {config.KERNWATCH_MEM_AVAIL_PCT}%)",
                             "rec": "Identify the ballooning process in the snapshot; restart it or add a memory limit."})
    # --- swap-thrash freeze precursors -----------------------------------
    # The failure this catches: RAM looks *fine* (MemAvailable high) while the
    # box dies. Anonymous pages get paged out over days; when a burst of demand
    # wakes them all at once, the swap-in storm saturates I/O and every task
    # blocks — including journald and secwatch itself, which is why such a
    # freeze leaves NO logs, no OOM kill and no panic. `mem_pressure` above is
    # blind to it (MemAvailable was 82% minutes before a real freeze here).
    #
    # Deliberately NOT alerting on "swap % used" alone: a box can sit at 92%
    # swap indefinitely and be perfectly healthy. What matters is whether the
    # system is actually STALLING (PSI). Running out of headroom is reported
    # once, by _check_swap, not every poll.
    # Trigger on a SUSTAINED stall, not an instantaneous one. The first cut used
    # `full avg10 >= 10`, which is ~1 second of stall in a 10s window — on a zram
    # box that is the compressor doing its job, not a freeze. It fired 22 times in
    # 22 days (10.9–15.5%, always back to 0.00 immediately) and the LLM analyst
    # amplified each blip into "restart uvicorn and VLLM". A real thrash pins
    # `full` near 100% for MINUTES, which a 60-second average captures and a
    # 10-second one cannot distinguish from normal zram work.
    #
    # Same class of error as the swap %-used threshold: zram changed what the
    # metric MEANS and the threshold wasn't re-derived for it.
    psi = _psi("memory")
    full10 = psi.get("full_avg10", 0.0)
    full60 = psi.get("full_avg60", 0.0)
    if full60 >= config.KERNWATCH_PSI_FULL_60 or full10 >= config.KERNWATCH_PSI_FULL_10:
        findings.append({
            "category": "mem_stall", "severity": "high",
            "trigger": (f"sustained memory stall: PSI full avg60={full60:.1f}% "
                        f"avg10={full10:.1f}% — tasks are blocking on memory"),
            "rec": ("A swap-thrash freeze may be starting. Top swap holders: "
                    + (_swap_top() or "n/a")
                    + ". Consider restarting the largest one, or lower vm.swappiness.")})
    swap = _check_swap(mi)
    if swap:
        findings.append(swap)

    try:
        load1 = float(open("/proc/loadavg").read().split()[0])
    except (OSError, ValueError):
        load1 = 0.0
    cores = os.cpu_count() or 1
    dstate = _dstate_count()
    if load1 > cores * config.KERNWATCH_LOAD_FACTOR and dstate >= config.KERNWATCH_DSTATE:
        findings.append({"category": "io_stall", "severity": "high",
                         "trigger": f"load {load1:.0f} on {cores} cores with {dstate} uninterruptible (D-state) procs",
                         "rec": "Storage/NFS stall likely — check the snapshot's D-state list and storage health."})
    temp = _max_temp()
    if temp and temp >= config.KERNWATCH_TEMP_WARN:
        findings.append({"category": "thermal", "severity": "high",
                         "trigger": f"max thermal zone {temp:.0f}°C (>= {config.KERNWATCH_TEMP_WARN}°C)",
                         "rec": "Check cooling immediately — approaching a thermal shutdown."})
    return findings


# ---- forensic snapshot (the always-safe, highest-value action) -----------

def capture_snapshot(reason):
    """Dump host state to a file so a subsequent hang isn't a black hole."""
    d = config.KERNWATCH_SNAPSHOT_DIR
    d.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    path = d / f"snapshot-{stamp}.txt"
    sec = [
        ("reason", reason),
        ("date", _run(["date"])[1]),
        ("uptime / load", _run(["uptime"])[1]),
        ("kernel", _run(["uname", "-a"])[1]),
        ("memory", _run(["free", "-h"])[1]),
        ("disk", _run(["df", "-h"])[1]),
        ("top by MEM", _run(["bash", "-c", "ps -eo pid,ppid,rss,pcpu,comm --sort=-rss | head -16"])[1]),
        ("top by CPU", _run(["bash", "-c", "ps -eo pid,ppid,rss,pcpu,comm --sort=-pcpu | head -16"])[1]),
        ("D-state (uninterruptible) procs", _run(["bash", "-c", "ps -eo pid,stat,wchan,comm | awk '$2 ~ /D/'"])[1]),
        ("temps", _run(["bash", "-c", "sensors 2>/dev/null || cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null"])[1]),
        ("failed units", _run(["systemctl", "--failed", "--no-legend"])[1]),
        ("recent kernel log", _run(["journalctl", "-k", "-n", "80", "--no-pager", "-o", "short-iso"])[1]),
    ]
    body = f"# secwatch forensic snapshot — {reason}\n\n" + "\n\n".join(
        f"===== {name} =====\n{val}" for name, val in sec)
    try:
        path.write_text(body)
    except OSError as exc:
        log.warning("snapshot write failed: %s", exc)
        return None
    # keep the last ~30
    try:
        snaps = sorted(d.glob("snapshot-*.txt"))
        for old in snaps[:-30]:
            old.unlink()
    except OSError:
        pass
    return str(path)


# ---- safe remediations (opt-in) ------------------------------------------

def _throttled(action, min_gap=900):
    now = time.time()
    if now - _last_action.get(action, 0) < min_gap:
        return True
    _last_action[action] = now
    return False


def remediate_disk_cleanup():
    """Reclaim space (best-effort; each step degrades gracefully w/o privilege)."""
    before = shutil.disk_usage("/")
    steps = []
    for label, cmd in [
        ("journal vacuum", ["journalctl", "--vacuum-size=500M"]),
        ("user journal vacuum", ["journalctl", "--user", "--vacuum-size=200M"]),
        ("apt clean", ["apt-get", "clean"]),
        ("docker prune", ["docker", "system", "prune", "-f"]),
    ]:
        rc, _, err = _run(cmd, timeout=120)
        steps.append(f"{label}: {'ok' if rc == 0 else 'skip(' + (err[:40] or 'no perm') + ')'}")
    after = shutil.disk_usage("/")
    freed = (after.free - before.free) / 1e9
    pct = round(after.used / after.total * 100)
    resolved = pct < config.KERNWATCH_DISK_PCT
    return (True, f"freed {freed:.1f} GB → {pct}% used [{'; '.join(steps)}]", resolved)


def remediate_restart_failed():
    """Restart systemd units currently in a failed state (capped)."""
    rc, out, _ = _run(["systemctl", "--failed", "--no-legend", "--plain"])
    units = [ln.split()[0] for ln in out.splitlines() if ln.strip()][:5]
    if not units:
        rc2, out2, _ = _run(["systemctl", "--user", "--failed", "--no-legend", "--plain"])
        units = [("--user", ln.split()[0]) for ln in out2.splitlines() if ln.strip()][:5]
    done = []
    for u in units:
        scope, name = (u if isinstance(u, tuple) else ("", u))
        cmd = ["systemctl"] + ([scope] if scope else []) + ["restart", name]
        rc, _, err = _run(cmd, timeout=30)
        done.append(f"{name}: {'restarted' if rc == 0 else 'failed(' + err[:30] + ')'}")
    if not done:
        return (True, "no failed units", True)
    # recheck
    rc, out, _ = _run(["systemctl", "--failed", "--no-legend"])
    resolved = not out.strip()
    return (True, "; ".join(done), resolved)


_REMEDIATIONS = {"disk_cleanup": remediate_disk_cleanup, "restart_failed": remediate_restart_failed}


# ---- orchestration -------------------------------------------------------

def record(conn, engine, f, action, result, detail, snapshot=None, now=None):
    now = now or time.time()
    conn.execute("INSERT INTO remediations(ts,category,severity,trigger,action,result,detail,snapshot)"
                 " VALUES(?,?,?,?,?,?,?,?)",
                 (now, f["category"], f["severity"], f.get("trigger", ""), action, result,
                  detail, snapshot))
    conn.commit()
    if engine is not None:
        act = f"[self-heal: {action} → {result}] " if action not in ("none", "advisory") else ""
        engine.emit("", f"kern_{f['category']}", f["severity"],
                    f"{act}{f.get('trigger', '')} — {detail}", host="kernel", now=now)


def prepare(f, now=None):
    """The BLOCKING half of handle(): snapshot capture + any auto-remediation.

    Touches no database, so it is safe to run in a worker thread. Returns the
    (action, result, detail, snapshot) tuple that record() then writes ON THE
    EVENT LOOP — sqlite connections are bound to the thread that created them.
    """
    now = now or time.time()
    global _last_snapshot
    snap = None
    # 1) snapshot on any high-severity precursor (always-safe; the whole point)
    if config.KERNWATCH_SNAPSHOT and f["severity"] == "high" and (now - _last_snapshot) > 120:
        snap = capture_snapshot(f"{f['category']}: {f.get('trigger', '')[:80]}")
        _last_snapshot = now
    # 2) an active fix if we have a safe one AND autofix is enabled
    fix = f.get("fix")
    if fix and config.KERNWATCH_AUTOFIX and fix in config.KERNWATCH_AUTOFIX_ACTIONS \
            and fix in _REMEDIATIONS and not _throttled(fix):
        ok, detail, resolved = _REMEDIATIONS[fix]()
        return fix, ("resolved" if resolved else "unresolved" if ok else "failed"), detail, snap
    # 3) otherwise: advisory (record the recommended fix) — esp. hardware faults
    return ("snapshot" if snap else "advisory"), "advisory", f["rec"], snap


def handle(conn, engine, f, now=None):
    """Decide + apply the action for one finding, and audit it. Synchronous —
    callers must already be on the thread that owns `conn`."""
    action, result, detail, snap = prepare(f, now)
    record(conn, engine, f, action, result, detail, snap, now)


def poll(conn, engine, now=None):
    """One kernwatch cycle. Returns the number of findings handled."""
    _seen_kernel.clear()
    findings = scan_kernel() + check_resources()
    for f in findings:
        try:
            handle(conn, engine, f, now)
        except Exception as exc:   # never let self-heal crash the host monitor
            log.error("kernwatch handle(%s) failed: %s", f.get("category"), exc)
    return len(findings)


class KernWatcher:
    def __init__(self, engine, conn):
        self.engine = engine
        self.conn = conn

    async def run(self):
        import asyncio
        if not config.KERNWATCH_ENABLED:
            return
        log.info("kernwatch on (snapshot=%s autofix=%s)", config.KERNWATCH_SNAPSHOT,
                 config.KERNWATCH_AUTOFIX)
        scan_kernel()   # seed the cursor so we don't replay history on first poll
        while True:
            await asyncio.sleep(config.KERNWATCH_INTERVAL)
            try:
                # Scans and snapshots are blocking (subprocess/proc walks) so they
                # go off the loop — but every DB write stays ON the loop, because
                # a sqlite connection may only be used from its creating thread.
                # Handing `self.conn` to a worker thread silently broke every
                # kernwatch alert for days; see healthwatch.run for the same split.
                _seen_kernel.clear()
                findings = await asyncio.to_thread(
                    lambda: scan_kernel() + check_resources())
                for f in findings:
                    action, result, detail, snap = await asyncio.to_thread(prepare, f)
                    record(self.conn, self.engine, f, action, result, detail, snap)
                if findings:
                    log.warning("kernwatch: %d hang-precursor finding(s) handled",
                                len(findings))
            except Exception as exc:
                log.error("kernwatch poll: %s", exc)

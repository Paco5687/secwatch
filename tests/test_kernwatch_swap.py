"""Swap-thrash freeze precursors.

The real incident this models: the box froze hard with NO logs, no OOM kill and no
panic. MemAvailable read 82% (healthy!) minutes beforehand, so the existing
mem_pressure check was blind. Anonymous pages had been paged out over days; a burst
of demand woke them all at once and the swap-in storm blocked every task —
including journald and secwatch, which is why the freeze left no evidence.

The anti-noise requirement is just as important: this host idles at 92% swap used
and is perfectly healthy, so swap %-used must never be a trigger on its own. Nor is
FULL swap, while nothing reads it back: it is reported once per episode, not every
poll (it fired 5,151 times in 30 days on idle, full zram before that changed).
"""
from secwatch import config, kernwatch


def _mem(swap_total_kb=8388608, swap_free_kb=4194304, avail_pct=80):
    total = 128 * 1024 * 1024
    return {"MemTotal": total, "MemAvailable": total * avail_pct // 100,
            "SwapTotal": swap_total_kb, "SwapFree": swap_free_kb}


def _setup(monkeypatch, psi, mem, tmp_path, swapin=0.0, disk_mb=0):
    monkeypatch.setattr(kernwatch, "_psi", lambda kind="memory": psi)
    monkeypatch.setattr(kernwatch, "_meminfo", lambda: mem)
    monkeypatch.setattr(kernwatch, "_swap_top", lambda n=5: "openclaw[1684] 771MB")
    monkeypatch.setattr(kernwatch, "_swapin_mb_s", lambda now=None: swapin)
    monkeypatch.setattr(kernwatch, "_swap_on_disk_mb", lambda: disk_mb)
    monkeypatch.setattr(kernwatch, "_swap_noted", None)
    monkeypatch.setattr(kernwatch, "_dstate_count", lambda: 0)
    monkeypatch.setattr(kernwatch, "_max_temp", lambda: 40.0)
    monkeypatch.setattr(kernwatch.shutil, "disk_usage",
                        lambda p: type("U", (), {"used": 10, "total": 100})())
    monkeypatch.setattr(config, "KERNWATCH_PSI_FULL_60", 20.0)
    monkeypatch.setattr(config, "KERNWATCH_PSI_FULL_10", 60.0)
    monkeypatch.setattr(config, "KERNWATCH_SWAP_FREE_MB", 256)
    monkeypatch.setattr(config, "KERNWATCH_SWAPIN_MB_S", 1.0)


def _swap_findings():
    return [x for x in kernwatch.check_resources() if x["category"] == "swap_exhausted"]


def _set_mem(monkeypatch, mem):
    monkeypatch.setattr(kernwatch, "_meminfo", lambda: mem)


def _cats(findings):
    return {f["category"] for f in findings}


def test_healthy_box_at_92_percent_swap_stays_quiet(monkeypatch, tmp_path):
    """THE anti-noise case: this host really does sit at 92% swap, stable for days.
    Alerting on swap %-used would be pure false-positive noise."""
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_free_kb=653312), tmp_path)          # 638MB free of 8GB = 92% used
    assert _cats(kernwatch.check_resources()) == set()


def test_memory_stall_fires_on_psi(monkeypatch, tmp_path):
    """PSI full=every task blocked on memory — the freeze is starting NOW."""
    _setup(monkeypatch, {"full_avg10": 88.0, "full_avg60": 61.0}, _mem(), tmp_path)
    f = [x for x in kernwatch.check_resources() if x["category"] == "mem_stall"]
    assert f and f[0]["severity"] == "high"
    assert "avg60=61.0%" in f[0]["trigger"]
    assert "openclaw[1684] 771MB" in f[0]["rec"]         # names the culprit


def test_stall_fires_even_when_memavailable_looks_healthy(monkeypatch, tmp_path):
    """The exact blind spot: 82% RAM available while the box is wedging."""
    _setup(monkeypatch, {"full_avg10": 75.0, "full_avg60": 44.0},
           _mem(avail_pct=82), tmp_path)
    cats = _cats(kernwatch.check_resources())
    assert "mem_stall" in cats
    assert "mem_pressure" not in cats                    # the old check is blind here


def test_full_idle_swap_is_reported_once(monkeypatch, tmp_path):
    """THE regression: 24GB of zram + disk swap sat full for two weeks with
    nothing reading it back (swap-in ~0, PSI 0), and the old rule re-reported it
    every poll — 5,151 times in 30 days, each with a forensic snapshot."""
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_free_kb=102400), tmp_path, swapin=0.0)   # 100MB free, idle
    f = _swap_findings()
    assert f and "100MB swap free" in f[0]["trigger"]
    assert f[0]["severity"] == "medium"                  # no snapshot for parked pages
    assert "nothing is reading it back" in f[0]["rec"]
    for _ in range(10):                                  # every later poll stays quiet
        assert _swap_findings() == []


def test_advice_points_at_memoryswapmax_not_memorymax(monkeypatch, tmp_path):
    """The old advice, "add MemoryMax=", made it worse: MemoryMax/MemoryHigh cap
    RAM, and the kernel enforces them by swapping the unit out."""
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_free_kb=102400), tmp_path)
    rec = _swap_findings()[0]["rec"]
    assert "MemorySwapMax=" in rec
    assert "push the excess INTO swap" in rec            # MemoryMax named only as a warning
    assert "openclaw[1684] 771MB" in rec                 # still names the holders


def test_full_swap_being_read_back_is_high(monkeypatch, tmp_path):
    """Pages coming back out of a full swap, with some of it on disk: that is
    how the swap-thrash freeze starts, so it is high and gets a snapshot."""
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_free_kb=51200), tmp_path, swapin=12.0, disk_mb=8191)
    f = _swap_findings()
    assert f and f[0]["severity"] == "high"
    assert "8191MB of it on disk" in f[0]["trigger"]
    assert "swap-in 12.0 MB/s" in f[0]["trigger"]
    assert "swap-thrash freeze starts" in f[0]["rec"]


def test_idle_full_swap_that_turns_busy_escalates_once(monkeypatch, tmp_path):
    """After the calm note, pages starting to come back is new information:
    say so once, at high. Then stay quiet whether it calms down or flares again."""
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_free_kb=102400), tmp_path, swapin=0.0, disk_mb=8191)
    assert [f["severity"] for f in _swap_findings()] == ["medium"]
    monkeypatch.setattr(kernwatch, "_swapin_mb_s", lambda now=None: 9.5)
    assert [f["severity"] for f in _swap_findings()] == ["high"]
    for rate in (9.5, 0.0, 20.0):
        monkeypatch.setattr(kernwatch, "_swapin_mb_s", lambda now=None, r=rate: r)
        assert _swap_findings() == []


def test_rearms_only_after_headroom_recovers(monkeypatch, tmp_path):
    """Report again only once swap has freed up (above 2x the floor) and filled
    again, so hovering around the floor can't flap."""
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_free_kb=102400), tmp_path)
    assert len(_swap_findings()) == 1
    _set_mem(monkeypatch, _mem(swap_free_kb=400 * 1024))     # above floor, below 2x
    assert _swap_findings() == []
    _set_mem(monkeypatch, _mem(swap_free_kb=102400))         # back down: still the same episode
    assert _swap_findings() == []
    _set_mem(monkeypatch, _mem(swap_free_kb=1024 * 1024))    # 1GB free: re-armed
    assert _swap_findings() == []
    _set_mem(monkeypatch, _mem(swap_free_kb=102400))         # a new episode
    assert len(_swap_findings()) == 1


def test_waits_for_a_swap_in_reading(monkeypatch, tmp_path):
    """The first poll after a start has no rate yet; wait one poll rather than
    guess the severity."""
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_free_kb=102400), tmp_path, swapin=None)
    assert _swap_findings() == []
    monkeypatch.setattr(kernwatch, "_swapin_mb_s", lambda now=None: 0.0)
    assert len(_swap_findings()) == 1


def _fake_open(monkeypatch, name, text):
    import builtins
    import io
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: (
        io.StringIO(text) if str(p) == name else real_open(p, *a, **k)))


def test_swapin_rate_from_vmstat(monkeypatch):
    monkeypatch.setattr(kernwatch, "_last_swapin", None)
    monkeypatch.setattr(kernwatch, "_PAGE", 4096)
    _fake_open(monkeypatch, "/proc/vmstat", "pswpin 1000\npswpout 5000\n")
    assert kernwatch._swapin_mb_s(now=1000.0) is None    # no baseline yet
    _fake_open(monkeypatch, "/proc/vmstat", "pswpin 16360\npswpout 5000\n")
    assert kernwatch._swapin_mb_s(now=1060.0) == 1.0     # 15360 pages = 60MB in 60s
    _fake_open(monkeypatch, "/proc/vmstat", "pswpin 5\n")   # counter went backwards
    assert kernwatch._swapin_mb_s(now=1120.0) is None


def test_swap_on_disk_ignores_zram(monkeypatch):
    _fake_open(monkeypatch, "/proc/swaps",
               "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
               "/swap.img                               file\t\t8388604\t\t8387580\t\t-1\n"
               "/dev/zram0                              partition\t16777212\t16777208\t100\n")
    assert kernwatch._swap_on_disk_mb() == 8190


def test_no_swap_configured_never_alerts(monkeypatch, tmp_path):
    _setup(monkeypatch, {"full_avg10": 0.0, "full_avg60": 0.0},
           _mem(swap_total_kb=0, swap_free_kb=0), tmp_path)
    assert "swap_exhausted" not in _cats(kernwatch.check_resources())


def test_missing_psi_is_not_a_crash(monkeypatch, tmp_path):
    """Kernels without PSI (or a container without /proc/pressure) must degrade."""
    _setup(monkeypatch, {}, _mem(), tmp_path)
    assert "mem_stall" not in _cats(kernwatch.check_resources())


def test_psi_parser_reads_real_format():
    import io
    sample = ("some avg10=1.23 avg60=4.56 avg300=7.89 total=69614212\n"
              "full avg10=0.50 avg60=2.00 avg300=3.00 total=69287988\n")
    import builtins
    real_open = builtins.open
    builtins.open = lambda p, *a, **k: (io.StringIO(sample)
                                        if "pressure" in str(p) else real_open(p, *a, **k))
    try:
        psi = kernwatch._psi("memory")
    finally:
        builtins.open = real_open
    assert psi["some_avg10"] == 1.23 and psi["full_avg10"] == 0.50
    assert psi["full_total"] == 69287988


def test_brief_zram_blip_does_not_alert(monkeypatch, tmp_path):
    """THE regression. Observed on this host 22 times in 22 days: PSI full
    avg10 of 10.9-15.5% with avg60 near zero — roughly a second of stall, then
    straight back to 0.00. On zram that is the compressor doing its job, not a
    freeze. The old `full avg10 >= 10` rule paged for every one, and the LLM
    analyst turned each into "restart uvicorn and VLLM"."""
    for full10 in (10.9, 11.0, 13.4, 15.5):
        _setup(monkeypatch, {"full_avg10": full10, "full_avg60": 1.2},
               _mem(), tmp_path)
        cats = _cats(kernwatch.check_resources())
        assert "mem_stall" not in cats, f"avg10={full10}% with avg60=1.2% must stay quiet"


def test_sustained_stall_still_alerts(monkeypatch, tmp_path):
    """A real thrash pins `full` for minutes — avg60 climbs, and that fires."""
    _setup(monkeypatch, {"full_avg10": 96.0, "full_avg60": 71.0}, _mem(), tmp_path)
    f = [x for x in kernwatch.check_resources() if x["category"] == "mem_stall"]
    assert f and f[0]["severity"] == "high"
    assert "avg60=71.0%" in f[0]["trigger"]


def test_severe_instantaneous_stall_still_alerts(monkeypatch, tmp_path):
    """A very high avg10 is worth knowing even before avg60 catches up."""
    _setup(monkeypatch, {"full_avg10": 82.0, "full_avg60": 4.0}, _mem(), tmp_path)
    assert "mem_stall" in _cats(kernwatch.check_resources())

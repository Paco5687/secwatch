"""Firewall/IDS syslog feed: parsing real pfSense/Snort/Suricata lines, keeping
only WAN blocks from the internet, and the collector's guard rails (sender
allowlist, coalescing, rate limit)."""
import asyncio
import contextlib
import os
import socket
import sqlite3

import pytest

from secwatch import config, db, fwlog

WAN = "73.162.80.15"
V4_TCP = ("<134>Dec  3 19:47:12 filterlog[12345]: 5,,,1000000103,igb0,match,block,in,4,0x0,,"
          f"241,54321,0,none,6,tcp,40,45.9.148.10,{WAN},47586,1433,0,S,1234567,,1024,,")
V4_UDP_5424 = ("<134>1 2026-12-03T19:47:12.123456-06:00 fw.home.arpa filterlog 12345 - - "
               f"5,,,1000000103,igb0,match,block,in,4,0x0,,241,54321,0,none,17,udp,40,"
               f"103.152.112.1,{WAN},47586,2121,20")
V6_TCP = ("<134>Dec  3 19:47:12 fw filterlog[1]: 5,,,1000000103,igb0,match,block,in,6,0x00,"
          "0x00000,57,tcp,6,40,2a00:1450:4001::1,2600:1700::2,443,22,0,S,1,,1024,,")
SNORT = ("<33>Dec  3 19:47:13 fw snort[4321]: [**] [1:2010935:3] ET SCAN Suspicious inbound "
         "to MSSQL port 1433 [**] [Classification: Potentially Bad Traffic] [Priority: 1] "
         f"{{TCP}} 52.95.110.1:4444 -> {WAN}:1433")
SURICATA_V6 = ("<33>1 2026-12-03T19:47:13-06:00 fw suricata 4321 - - [Drop] [**] "
               "[1:2400001:3] ET DROP Spamhaus DROP Listed Traffic Inbound group 2 [**] "
               "[Classification: Misc Attack] [Priority: 2] {UDP} [2a00:1450:4001::1]:53 -> "
               "[2600:1700::2]:5353")


def test_filterlog_ipv4_tcp():
    r = fwlog.parse_line(V4_TCP)
    assert r == {"kind": "block", "action": "block", "direction": "in", "iface": "igb0",
                 "proto": "tcp", "src": "45.9.148.10", "dst": WAN, "sport": 47586,
                 "dport": 1433, "sensor": ""}


def test_filterlog_rfc5424_udp_and_hostname():
    r = fwlog.parse_line(V4_UDP_5424)
    assert (r["proto"], r["src"], r["dport"], r["sensor"]) == ("udp", "103.152.112.1", 2121,
                                                               "fw.home.arpa")


def test_filterlog_ipv6():
    r = fwlog.parse_line(V6_TCP)
    assert (r["src"], r["dst"], r["dport"]) == ("2a00:1450:4001::1", "2600:1700::2", 22)


@pytest.mark.parametrize("line", [
    V4_TCP.replace(",block,", ",pass,"),                     # not a block
    V4_TCP.replace(",in,4,", ",out,4,"),                     # outbound
    V4_TCP.replace("45.9.148.10", "192.168.10.5"),             # internal source (VLAN rule)
    "<38>Dec  3 19:47:14 dhcpd[1]: DHCPACK on 10.0.0.2",     # other program
    "<134>Dec  3 19:47:12 filterlog[1]: 5,,,1,igb0,match,block,in,4,0x0",   # truncated
    "<134>Dec  3 19:47:12 filterlog[1]: 5,,,1,igb0,match,block,in,4,0x0,,241,1,0,none,6,tcp,40,"
    "not-an-ip,1.2.3.4,1,2",
    "complete garbage", "",
])
def test_lines_that_are_not_kept(line):
    assert fwlog.parse_line(line) is None


def test_interface_filter(monkeypatch):
    monkeypatch.setattr(config, "FWLOG_INTERFACES", ["pppoe0"])
    assert fwlog.parse_line(V4_TCP) is None
    monkeypatch.setattr(config, "FWLOG_INTERFACES", ["igb0"])
    assert fwlog.parse_line(V4_TCP)


def test_snort_alert():
    r = fwlog.parse_line(SNORT)
    assert r["kind"] == "ids" and r["priority"] == 1 and r["sid"] == "1:2010935"
    assert r["sig"] == "ET SCAN Suspicious inbound to MSSQL port 1433 (Potentially Bad Traffic)"
    assert (r["src"], r["sport"], r["dst"], r["dport"]) == ("52.95.110.1", 4444, WAN, 1433)


def test_suricata_ipv6_bracketed():
    r = fwlog.parse_line(SURICATA_V6)
    assert r["kind"] == "ids" and r["proto"] == "udp" and r["priority"] == 2
    assert (r["src"], r["sport"], r["dport"]) == ("2a00:1450:4001::1", 53, 5353)


def test_parse_listen():
    assert fwlog.parse_listen("10.0.0.5:5514") == ("10.0.0.5", 5514)
    assert fwlog.parse_listen("[::]:5514") == ("::", 5514)
    assert fwlog.parse_listen("5514") == ("127.0.0.1", 5514)


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "t.db")
    c = db.connect()
    yield c
    c.close()


def test_collector_sender_allowlist_coalescing_and_flush(conn, monkeypatch):
    monkeypatch.setattr(config, "FWLOG_ALLOWED_SENDERS", ["192.168.1.1"])
    monkeypatch.setattr(config, "FWLOG_MAX_RATE", 1000)
    col = fwlog.Collector(conn)
    before = dict(fwlog.STATS)
    col.datagram_received(V4_TCP.encode(), ("192.168.1.77", 514))     # wrong sender
    assert fwlog.STATS["rejected_sender"] == before["rejected_sender"] + 1
    for _ in range(5):                                                # same flow ×5
        col.datagram_received(V4_TCP.encode(), ("192.168.1.1", 514))
    col.datagram_received(SNORT.encode(), ("::ffff:192.168.1.1", 514))  # v4-mapped sender
    assert col.flush() == 2
    rows = {r["kind"]: dict(r) for r in conn.execute("SELECT * FROM fw_events")}
    assert rows["block"]["count"] == 5 and rows["block"]["dport"] == 1433
    assert rows["ids"]["priority"] == 1
    assert col.flush() == 0


def test_collector_rate_limit_drops_excess(conn, monkeypatch):
    monkeypatch.setattr(config, "FWLOG_ALLOWED_SENDERS", ["192.168.1.1/32"])
    monkeypatch.setattr(config, "FWLOG_MAX_RATE", 3)
    col = fwlog.Collector(conn)
    dropped = fwlog.STATS["dropped"]
    for i in range(10):
        col.datagram_received(V4_TCP.replace("1433", str(2000 + i)).encode(), ("192.168.1.1", 514))
    assert fwlog.STATS["dropped"] - dropped >= 6
    assert col.flush() <= 4


def test_run_refuses_without_allowed_senders(conn, monkeypatch):
    monkeypatch.setattr(config, "FWLOG_ALLOWED_SENDERS", [])
    asyncio.run(fwlog.run(conn))
    assert "allowed_senders" in fwlog.STATS["error"] and not fwlog.STATS["listening"]


def test_schema_has_fw_events(conn):
    cols = {r[1] for r in conn.execute("PRAGMA table_info(fw_events)")}
    assert {"ts", "kind", "src", "dst", "dport", "sig", "priority", "count"} <= cols
    assert isinstance(conn, sqlite3.Connection)


# ---- held socket (systemd socket activation) ---------------------------------
def _udp(host="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, 0))
    return s, s.getsockname()[1]


def test_systemd_fds_only_for_this_process(monkeypatch):
    monkeypatch.setenv("LISTEN_FDS", "2")
    monkeypatch.setenv("LISTEN_PID", str(os.getpid()))
    assert fwlog._systemd_fds() == [3, 4]
    monkeypatch.setenv("LISTEN_PID", str(os.getpid() + 1))     # meant for our parent
    assert fwlog._systemd_fds() == []
    monkeypatch.setenv("LISTEN_PID", "junk")
    assert fwlog._systemd_fds() == []


def test_held_socket_adopts_a_duplicate_of_the_matching_socket():
    held, port = _udp()
    other, _ = _udp()
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    r, w = os.pipe()
    try:
        s = fwlog.held_socket("127.0.0.1", port, fds=[r, tcp.fileno(), other.fileno(), held.fileno()])
        assert s is not None and s.getsockname() == ("127.0.0.1", port)
        assert s.fileno() != held.fileno()
        s.close()                                   # secwatch's copy goes away...
        assert held.getsockname()[1] == port        # ...systemd's stays bound
        os.fstat(r)                                 # unrelated descriptors left open
        assert other.getsockname() and tcp.fileno() >= 0
        assert fwlog.held_socket("127.0.0.1", port, fds=[other.fileno()]) is None
        assert fwlog.held_socket("10.0.0.5", port, fds=[held.fileno()]) is None
    finally:
        for x in (held, other, tcp):
            x.close()
        os.close(r)
        os.close(w)


def test_run_listens_on_the_held_socket_and_the_port_outlives_it(conn, monkeypatch):
    held, port = _udp()
    monkeypatch.setattr(config, "FWLOG_LISTEN", f"127.0.0.1:{port}")
    monkeypatch.setattr(config, "FWLOG_ALLOWED_SENDERS", ["127.0.0.1"])
    monkeypatch.setattr(fwlog, "_systemd_fds", lambda: [held.fileno()])
    monkeypatch.setattr(fwlog, "FLUSH_SECS", 0.05)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    async def go():
        task = asyncio.create_task(fwlog.run(conn))
        await asyncio.sleep(0.1)
        assert fwlog.STATS["listening"] and fwlog.STATS["socket"] == "systemd"
        tx.sendto(V4_TCP.encode(), ("127.0.0.1", port))
        await asyncio.sleep(0.3)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    try:
        asyncio.run(go())
        assert conn.execute("SELECT COUNT(*) FROM fw_events").fetchone()[0] == 1
        # secwatch's listener is gone (a restart), but the port is still bound:
        # a line sent now waits in the buffer instead of bouncing as "unreachable"
        tx.sendto(V4_TCP.encode(), ("127.0.0.1", port))
        held.settimeout(1)
        assert b"filterlog" in held.recv(4096)
    finally:
        tx.close()
        held.close()


# ---- feed silence --------------------------------------------------------------
NOW = 1_796_400_000.0


def _blocks(conn, first_min_ago, last_min_ago, every_min=1, count=1):
    for m in range(last_min_ago, first_min_ago + 1, every_min):
        conn.execute("INSERT INTO fw_events(ts, kind, src, dst, dport, proto, count) "
                     "VALUES (?,?,?,?,?,?,?)", (NOW - m * 60, "block", "45.9.148.10", WAN, 23,
                                                "tcp", count))
    conn.commit()


def test_silence_alerts_when_a_steady_feed_stops(conn, monkeypatch):
    monkeypatch.setattr(config, "FWLOG_SILENCE_MINUTES", 10)
    assert fwlog.silence_status(conn, NOW)["alert"] is False           # no feed at all
    _blocks(conn, 180, 15, count=10)                                    # 10/min, stopped 15 min ago
    s = fwlog.silence_status(conn, NOW)
    assert s["alert"] and s["silent_secs"] == 900 and 9 < s["rate_per_min"] < 11
    assert not fwlog.silence_status(conn, NOW - 600)["alert"]           # 5 min silent: not yet
    monkeypatch.setattr(config, "FWLOG_SILENCE_MINUTES", 0)             # turned off
    assert not fwlog.silence_status(conn, NOW)["alert"]


def test_silence_scales_with_a_quiet_feed(conn, monkeypatch):
    monkeypatch.setattr(config, "FWLOG_SILENCE_MINUTES", 10)
    _blocks(conn, 600, 0, every_min=10)                                 # one block per 10 min
    assert not fwlog.silence_status(conn, NOW + 15 * 60)["alert"]      # a normal gap
    assert fwlog.silence_status(conn, NOW + 240 * 60)["alert"]         # 4 h: ~24 missing


def test_silence_needs_an_hour_of_history(conn, monkeypatch):
    monkeypatch.setattr(config, "FWLOG_SILENCE_MINUTES", 10)
    _blocks(conn, 40, 30, count=50)                                     # new feed, then quiet
    s = fwlog.silence_status(conn, NOW)
    assert not s["alert"] and s["silent_secs"] == 1800 and s["rate_per_min"] is None

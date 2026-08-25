"""RDAP egress enrichment.

Born from a real investigation: an `egress_new` alert said only
"new outbound connection to 66.33.60.35". It took a DNS-log dig on another
machine to learn that was Vercel. rDNS was blank — as it is for most CDN/PaaS
space, i.e. exactly when you most want to know who you're talking to.

The load-bearing property is that this can NEVER slow down or break detection:
lookup() must not touch the network, and warm() must swallow everything.
"""
import time

import pytest

from secwatch import config, rdap

ARIN_SAMPLE = {
    "name": "VERCEL-02",
    "startAddress": "66.33.60.0", "endAddress": "66.33.60.255",
    "entities": [{"vcardArray": ["vcard", [
        ["version", {}, "text", "4.0"],
        ["fn", {}, "text", "Vercel, Inc"]]]}],
}


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setattr(rdap, "CACHE_FILE", tmp_path / "rdap.json")
    monkeypatch.setattr(rdap, "_cache", None)
    monkeypatch.setattr(config, "RDAP_ENABLED", True)
    monkeypatch.setattr(config, "RDAP_MAX_PER_CYCLE", 5)


def test_lookup_never_touches_the_network(monkeypatch):
    """lookup() runs on the event loop. A network call there stalls detection."""
    def boom(ip):
        raise AssertionError("lookup() must not query the network")
    monkeypatch.setattr(rdap, "_query", boom)
    assert rdap.lookup("66.33.60.35") == ""      # cache miss, no exception


def test_warm_then_lookup_names_the_owner(monkeypatch):
    monkeypatch.setattr(rdap, "_query", lambda ip: ARIN_SAMPLE)
    assert rdap.warm(["66.33.60.35"]) == 1
    assert rdap.lookup("66.33.60.35") == "Vercel, Inc — VERCEL-02"


def test_one_lookup_covers_the_whole_netblock(monkeypatch):
    """The alert fires on rotating CDN IPs; caching per-IP would mean a lookup
    per address forever. Cache the RANGE the registry returned."""
    calls = []
    monkeypatch.setattr(rdap, "_query", lambda ip: calls.append(ip) or ARIN_SAMPLE)
    rdap.warm(["66.33.60.35"])
    for ip in ("66.33.60.0", "66.33.60.99", "66.33.60.255"):
        assert rdap.lookup(ip) == "Vercel, Inc — VERCEL-02"
    assert len(calls) == 1, "neighbours in the same block must hit cache"
    assert rdap.lookup("66.33.61.1") == "", "a different block must miss"


def test_network_failure_degrades_to_empty(monkeypatch):
    def boom(ip):
        raise OSError("registry unreachable")
    monkeypatch.setattr(rdap, "_query", boom)
    assert rdap.warm(["1.2.3.4"]) == 0           # no raise
    assert rdap.lookup("1.2.3.4") == ""          # alert just shows the bare IP


def test_failures_are_negatively_cached(monkeypatch):
    """A registry outage must not become a lookup storm every poll cycle."""
    calls = []

    def boom(ip):
        calls.append(ip)
        raise OSError("down")
    monkeypatch.setattr(rdap, "_query", boom)
    for _ in range(5):
        rdap.warm(["1.2.3.4"])
    assert len(calls) == 1, "should retry only after NEG_TTL"


def test_malformed_response_is_not_cached(monkeypatch):
    monkeypatch.setattr(rdap, "_query", lambda ip: {"name": "X"})   # no addresses
    assert rdap.warm(["1.2.3.4"]) == 0
    assert rdap.lookup("1.2.3.4") == ""


def test_disabled_does_nothing(monkeypatch):
    monkeypatch.setattr(config, "RDAP_ENABLED", False)
    monkeypatch.setattr(rdap, "_query", lambda ip: ARIN_SAMPLE)
    assert rdap.warm(["66.33.60.35"]) == 0


def test_per_cycle_cap_is_respected(monkeypatch):
    monkeypatch.setattr(config, "RDAP_MAX_PER_CYCLE", 2)
    calls = []
    monkeypatch.setattr(rdap, "_query", lambda ip: calls.append(ip) or ARIN_SAMPLE)
    rdap.warm([f"1.2.3.{i}" for i in range(10)])
    assert len(calls) == 2, "a burst of new destinations must not stall the poll"


def test_cache_survives_a_restart(monkeypatch, tmp_path):
    monkeypatch.setattr(rdap, "_query", lambda ip: ARIN_SAMPLE)
    rdap.warm(["66.33.60.35"])
    monkeypatch.setattr(rdap, "_cache", None)          # simulate process restart
    assert rdap.lookup("66.33.60.35") == "Vercel, Inc — VERCEL-02"


def test_expired_entries_are_ignored(monkeypatch):
    monkeypatch.setattr(rdap, "_query", lambda ip: ARIN_SAMPLE)
    rdap.warm(["66.33.60.35"])
    rdap._cache["nets"][0]["ts"] = time.time() - rdap.TTL - 1
    assert rdap.lookup("66.33.60.35") == ""


def test_garbage_ip_is_harmless():
    assert rdap.lookup("not-an-ip") == ""
    assert rdap.lookup("") == ""

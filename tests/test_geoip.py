"""The hand-rolled MaxMind DB reader, checked against databases built here by a
tiny writer — every record size, IPv4 inside an IPv6 tree, pointers, and a
corrupt file (which must degrade to "no location", never raise)."""
import ipaddress
import struct

import pytest

from secwatch import config, geoip


# ---- a minimal MMDB writer (test-only) ------------------------------------
def _ctrl(typ, size):
    first, ext = (typ << 5, b"") if typ <= 7 else (0, bytes([typ - 7]))
    if size < 29:
        return bytes([first | size]) + ext
    if size < 285:
        return bytes([first | 29]) + ext + bytes([size - 29])
    return bytes([first | 30]) + ext + (size - 285).to_bytes(2, "big")


def _enc(v):
    if isinstance(v, Ptr):
        return bytes([0x20 | (v.off >> 8)]) + bytes([v.off & 0xFF])
    if isinstance(v, dict):
        return _ctrl(7, len(v)) + b"".join(_enc(k) + _enc(x) for k, x in v.items())
    if isinstance(v, list):
        return _ctrl(11, len(v)) + b"".join(_enc(x) for x in v)
    if isinstance(v, str):
        b = v.encode()
        return _ctrl(2, len(b)) + b
    if isinstance(v, bool):
        return _ctrl(14, int(v))
    if isinstance(v, float):
        return _ctrl(3, 8) + struct.pack(">d", v)
    if isinstance(v, U16):
        b = int(v).to_bytes(2, "big")
        return _ctrl(5, 2) + b
    if isinstance(v, U64):
        b = int(v).to_bytes(8, "big")
        return _ctrl(9, 8) + b
    if isinstance(v, int):
        b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
        return _ctrl(6, len(b)) + b
    raise TypeError(v)


class Ptr:
    def __init__(self, off):
        self.off = off


class U16(int):
    pass


class U64(int):
    pass


def build_mmdb(networks, record_size=24, ip_version=6, prefix=b"", db_type="Test-City"):
    """networks: [(cidr, record)]; `prefix` is raw bytes placed at the start of
    the data section (so records can Ptr into it)."""
    nodes = [[None, None]]
    data = bytearray(prefix)
    for cidr, rec in networks:
        net = ipaddress.ip_network(cidr)
        bits_total = 128 if ip_version == 6 else 32
        value, plen = int(net.network_address), net.prefixlen
        if net.version == 4 and ip_version == 6:
            plen += 96                      # ::a.b.c.d
        bits = [(value >> (bits_total - 1 - i)) & 1 for i in range(plen)]
        off = len(data)
        data += _enc(rec)
        node = 0
        for i, b in enumerate(bits):
            if i == len(bits) - 1:
                nodes[node][b] = ("data", off)
            else:
                if nodes[node][b] is None:
                    nodes.append([None, None])
                    nodes[node][b] = ("node", len(nodes) - 1)
                node = nodes[node][b][1]
    n = len(nodes)

    def val(slot):
        if slot is None:
            return n
        return slot[1] if slot[0] == "node" else n + 16 + slot[1]

    tree = bytearray()
    for left, right in nodes:
        lv, rv = val(left), val(right)
        if record_size == 24:
            tree += lv.to_bytes(3, "big") + rv.to_bytes(3, "big")
        elif record_size == 28:
            tree += ((lv & 0xFFFFFF).to_bytes(3, "big")
                     + bytes([((lv >> 24) << 4) | (rv >> 24)])
                     + (rv & 0xFFFFFF).to_bytes(3, "big"))
        else:
            tree += lv.to_bytes(4, "big") + rv.to_bytes(4, "big")
    meta = {"node_count": n, "record_size": U16(record_size), "ip_version": U16(ip_version),
            "database_type": db_type, "languages": ["en"], "build_epoch": U64(1764547200),
            "binary_format_major_version": U16(2), "binary_format_minor_version": U16(0),
            "description": {"en": "test"}}
    return bytes(tree) + b"\x00" * 16 + bytes(data) + geoip._META_MARKER + _enc(meta)


def _city(cc, country, city, lat, lon):
    return {"country": {"iso_code": cc, "names": {"en": country}},
            "city": {"names": {"en": city}},
            "subdivisions": [{"names": {"en": "Region"}}],
            "location": {"latitude": lat, "longitude": lon, "accuracy_radius": U16(20)}}


NETS = [("45.9.148.0/24", _city("NL", "Netherlands", "Amsterdam", 52.37, 4.9)),
        ("8.8.8.0/24", _city("US", "United States", "Mountain View", 37.42, -122.08)),
        ("2001:4860::/32", _city("US", "United States", "Montreal-ish", 45.5, -73.6))]


@pytest.mark.parametrize("record_size", [24, 28, 32])
def test_reader_all_record_sizes(tmp_path, record_size):
    p = tmp_path / "city.mmdb"
    p.write_bytes(build_mmdb(NETS, record_size=record_size))
    r = geoip.Reader(p)
    assert r.record_size == record_size and r.database_type == "Test-City"
    rec = r.get("45.9.148.10")
    assert rec["country"]["iso_code"] == "NL"
    assert rec["location"]["latitude"] == pytest.approx(52.37)
    assert r.get("8.8.8.8")["city"]["names"]["en"] == "Mountain View"
    assert r.get("2001:4860:4860::8888")["city"]["names"]["en"] == "Montreal-ish"
    assert r.get("::ffff:45.9.148.1")["country"]["iso_code"] == "NL"   # v4-mapped
    assert r.get("9.9.9.9") is None
    assert r.get("10.0.0.1") is None


def test_ipv4_only_database(tmp_path):
    p = tmp_path / "v4.mmdb"
    p.write_bytes(build_mmdb(NETS[:2], ip_version=4))
    r = geoip.Reader(p)
    assert r.get("45.9.148.200")["country"]["iso_code"] == "NL"
    assert r.get("2001:4860::1") is None


def test_pointers_are_followed(tmp_path):
    shared = _enc("Shared Org")             # lives at data offset 0
    nets = [("45.9.148.0/24", {"autonomous_system_number": 49447,
                               "autonomous_system_organization": Ptr(0)})]
    p = tmp_path / "asn.mmdb"
    p.write_bytes(build_mmdb(nets, prefix=shared, db_type="Test-ASN"))
    assert geoip.Reader(p).get("45.9.148.1")["autonomous_system_organization"] == "Shared Org"


def test_lookup_flattens_city_and_asn(tmp_path, monkeypatch):
    city, asn = tmp_path / "c.mmdb", tmp_path / "a.mmdb"
    city.write_bytes(build_mmdb(NETS))
    asn.write_bytes(build_mmdb([("45.9.148.0/24", {"autonomous_system_number": 49447,
                                                   "autonomous_system_organization": "Nice IT"})],
                               db_type="Test-ASN"))
    monkeypatch.setattr(config, "GEOIP_CITY_DB", str(city))
    monkeypatch.setattr(config, "GEOIP_ASN_DB", str(asn))
    geoip._cache.clear()
    g = geoip.lookup("45.9.148.10")
    assert g == {"cc": "NL", "country": "Netherlands", "city": "Amsterdam", "region": "Region",
                 "lat": 52.37, "lon": 4.9, "radius": 20, "asn": 49447, "org": "Nice IT"}
    assert geoip.lookup("192.168.1.1") == {}
    st = geoip.status()
    assert st["city"]["type"] == "Test-City" and st["asn"]["type"] == "Test-ASN"


def test_corrupt_or_missing_database_degrades(tmp_path, monkeypatch):
    bad = tmp_path / "bad.mmdb"
    bad.write_bytes(b"\x00" * 64 + geoip._META_MARKER + b"\xff\xff")
    monkeypatch.setattr(config, "GEOIP_CITY_DB", str(bad))
    monkeypatch.setattr(config, "GEOIP_ASN_DB", str(tmp_path / "missing.mmdb"))
    geoip._cache.clear()
    assert geoip.lookup("45.9.148.10") == {}
    st = geoip.status()
    assert st["city"]["error"] and st["asn"]["error"]


def test_truncated_tree_is_rejected(tmp_path):
    raw = build_mmdb(NETS)
    p = tmp_path / "t.mmdb"
    # metadata that claims far more nodes than the file holds
    meta_at = raw.rfind(geoip._META_MARKER)
    p.write_bytes(raw[:meta_at] + geoip._META_MARKER +
                  _enc({"node_count": 10**7, "record_size": U16(24), "ip_version": U16(6)}))
    with pytest.raises(geoip.MMDBError):
        geoip.Reader(p)


def test_refresh_never_touches_operator_databases(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "GEOIP_AUTO_UPDATE", True)
    monkeypatch.setattr(config, "GEOIP_DIR", tmp_path)
    monkeypatch.setattr(config, "GEOIP_CITY_DB", str(tmp_path / "GeoLite2-City.mmdb"))
    monkeypatch.setattr(config, "GEOIP_ASN_DB", str(tmp_path / "GeoLite2-ASN.mmdb"))

    def boom(*a, **k):
        raise AssertionError("must not download over an operator-supplied database")
    monkeypatch.setattr(geoip, "_download", boom)
    assert geoip.refresh() == {}


def test_months_rolls_back_across_new_year():
    jan = 1767268800       # 2026-01-01T12:00Z
    assert geoip._months(jan) == ["2026-01", "2025-12"]

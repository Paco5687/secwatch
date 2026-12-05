"""Where is this IP? — offline geolocation for the threat map.

Reads MaxMind-format (.mmdb) databases: DB-IP Lite (free, no account, CC BY 4.0
— the default, auto-downloaded monthly) or MaxMind GeoLite2/GeoIP2 if you point
`geoip.city_db` / `geoip.asn_db` at your own files. Lookups never touch the
network: an attacker's address is never sent to a third-party API, there's no
daily quota to blow through during a scan wave, and the map works offline.

Why a hand-rolled reader instead of the `maxminddb` package: the format is small
and stable, and every secwatch node upgrades by `git pull` — a new pip
dependency would silently break nodes that never re-run pip. The reader is
defensive (bounds-checked, depth-limited) because the database is a downloaded
file, and a corrupt one must degrade to "no location", never crash the service.
"""
import gzip
import ipaddress
import json
import logging
import mmap
import struct
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__, config

log = logging.getLogger("secwatch.geoip")

_META_MARKER = b"\xab\xcd\xefMaxMind.com"
_MAX_DEPTH = 32


class MMDBError(Exception):
    pass


class _Decoder:
    """MaxMind DB data-section decoder. Offsets are absolute file offsets;
    pointers are relative to `base`; nothing may be read at or past `end`."""

    def __init__(self, buf, base, end):
        self.buf, self.base, self.end = buf, base, end

    def _bytes(self, off, n):
        if off < 0 or n < 0 or off + n > self.end:
            raise MMDBError("read past end of data section")
        return self.buf[off:off + n]

    def _pointer(self, ctrl, off):
        ss, vvv = (ctrl >> 3) & 0x3, ctrl & 0x7
        if ss == 0:
            return (vvv << 8) | self._bytes(off, 1)[0], off + 1
        if ss == 1:
            return ((vvv << 16) | int.from_bytes(self._bytes(off, 2), "big")) + 2048, off + 2
        if ss == 2:
            return ((vvv << 24) | int.from_bytes(self._bytes(off, 3), "big")) + 526336, off + 3
        return int.from_bytes(self._bytes(off, 4), "big"), off + 4

    def decode(self, off, depth=0):
        """Decode the value at `off`; return (value, offset after it)."""
        if depth > _MAX_DEPTH:
            raise MMDBError("data nested too deeply")
        ctrl = self._bytes(off, 1)[0]
        off += 1
        typ = ctrl >> 5
        if typ == 1:                                    # pointer
            ptr, off = self._pointer(ctrl, off)
            value, _ = self.decode(self.base + ptr, depth + 1)
            return value, off
        if typ == 0:                                    # extended type
            typ = 7 + self._bytes(off, 1)[0]
            off += 1
            if not 8 <= typ <= 15:
                raise MMDBError(f"bad extended type {typ}")
        size = ctrl & 0x1F
        if typ == 14:                                   # boolean: value is the size
            return bool(size), off
        if size == 29:
            size = 29 + self._bytes(off, 1)[0]
            off += 1
        elif size == 30:
            size = 285 + int.from_bytes(self._bytes(off, 2), "big")
            off += 2
        elif size == 31:
            size = 65821 + int.from_bytes(self._bytes(off, 3), "big")
            off += 3
        if typ == 7:                                    # map
            out = {}
            for _ in range(size):
                key, off = self.decode(off, depth + 1)
                val, off = self.decode(off, depth + 1)
                out[key] = val
            return out, off
        if typ == 11:                                   # array
            arr = []
            for _ in range(size):
                val, off = self.decode(off, depth + 1)
                arr.append(val)
            return arr, off
        raw = self._bytes(off, size)
        off += size
        if typ == 2:
            return raw.decode("utf-8", "replace"), off
        if typ == 3:
            if size != 8:
                raise MMDBError("bad double size")
            return struct.unpack(">d", raw)[0], off
        if typ == 15:
            if size != 4:
                raise MMDBError("bad float size")
            return struct.unpack(">f", raw)[0], off
        if typ == 4:
            return bytes(raw), off
        if typ in (5, 6, 9, 10):                        # uint16/32/64/128
            return int.from_bytes(raw, "big"), off
        if typ == 8:                                    # int32
            v = int.from_bytes(raw, "big")
            return (v - (1 << 32) if size == 4 and v >= 1 << 31 else v), off
        raise MMDBError(f"unsupported data type {typ}")


class Reader:
    """A MaxMind DB file opened read-only via mmap."""

    def __init__(self, path):
        self.path = str(path)
        with open(path, "rb") as f:
            self._buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        buf = self._buf
        marker = buf.rfind(_META_MARKER, max(0, len(buf) - 128 * 1024))
        if marker < 0:
            raise MMDBError(f"{path}: not a MaxMind DB (no metadata marker)")
        meta_start = marker + len(_META_MARKER)
        meta, _ = _Decoder(buf, meta_start, len(buf)).decode(meta_start)
        if not isinstance(meta, dict):
            raise MMDBError(f"{path}: bad metadata")
        self.meta = meta
        try:
            self.node_count = int(meta["node_count"])
            self.record_size = int(meta["record_size"])
            self.ip_version = int(meta["ip_version"])
        except (KeyError, TypeError, ValueError) as exc:
            raise MMDBError(f"{path}: incomplete metadata") from exc
        if self.record_size not in (24, 28, 32):
            raise MMDBError(f"{path}: unsupported record size {self.record_size}")
        self.node_bytes = self.record_size // 4
        self.tree_size = self.node_bytes * self.node_count
        if self.tree_size + 16 > marker:
            raise MMDBError(f"{path}: search tree larger than file")
        self._data = _Decoder(buf, self.tree_size + 16, marker)
        self._ipv4_start = 0
        if self.ip_version == 6:
            node = 0
            for _ in range(96):          # IPv4 lives at ::a.b.c.d (96 zero bits)
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
            self._ipv4_start = node

    def _record(self, node, bit):
        off = node * self.node_bytes
        b = self._buf[off:off + self.node_bytes]
        if len(b) != self.node_bytes:
            raise MMDBError("node offset outside search tree")
        if self.record_size == 24:
            return int.from_bytes(b[3 * bit:3 * bit + 3], "big")
        if self.record_size == 28:
            if bit == 0:
                return ((b[3] & 0xF0) << 20) | int.from_bytes(b[0:3], "big")
            return ((b[3] & 0x0F) << 24) | int.from_bytes(b[4:7], "big")
        return int.from_bytes(b[4 * bit:4 * bit + 4], "big")

    def get(self, ip):
        """The record for `ip` (usually a dict), or None if not in the database."""
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if addr.version == 6 and self.ip_version == 4:
            return None
        if addr.version == 4:
            bits, node = 32, self._ipv4_start
        else:
            bits, node = 128, 0
        value = int(addr)
        for i in range(bits):
            if node >= self.node_count:
                break
            node = self._record(node, (value >> (bits - 1 - i)) & 1)
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MMDBError("search tree did not terminate")
        off = (node - self.node_count) - 16
        return self._data.decode(self._data.base + off)[0]

    @property
    def build_epoch(self):
        return int(self.meta.get("build_epoch") or 0)

    @property
    def database_type(self):
        return str(self.meta.get("database_type") or "")


# ---- process-wide lookup ------------------------------------------------
_lock = threading.Lock()
_readers = {"city": None, "asn": None}
_mtimes = {"city": None, "asn": None}
_cache = {}
_CACHE_MAX = 20000
_errors = {}


def _db_path(kind):
    return Path(config.GEOIP_CITY_DB if kind == "city" else config.GEOIP_ASN_DB)


def _reader(kind):
    """The open reader for `kind`, reopened when the file on disk changed."""
    path = _db_path(kind)
    try:
        mtime = path.stat().st_mtime
    except OSError:
        if _readers[kind] is not None:
            with _lock:
                _readers[kind] = None
                _cache.clear()
        return None
    if _readers[kind] is not None and _mtimes[kind] == mtime:
        return _readers[kind]
    try:
        r = Reader(path)
    except (OSError, ValueError, MMDBError) as exc:
        if _errors.get(kind) != str(exc):
            log.warning("geoip: cannot open %s: %s", path, exc)
        _errors[kind] = str(exc)
        return None
    with _lock:
        # The previous reader is not closed explicitly: another thread may be
        # mid-lookup on it. Dropping the reference lets the GC unmap it.
        _readers[kind], _mtimes[kind] = r, mtime
        _cache.clear()
    _errors.pop(kind, None)
    log.info("geoip: loaded %s (%s, built %s)", path, r.database_type,
             time.strftime("%Y-%m-%d", time.gmtime(r.build_epoch)) if r.build_epoch else "?")
    return r


def _en(node):
    if not isinstance(node, dict):
        return ""
    names = node.get("names")
    return names.get("en", "") if isinstance(names, dict) else ""


def lookup(ip):
    """{"cc","country","city","region","lat","lon","radius","asn","org"} for a
    public IP; {} if unknown or no database is installed. Never raises."""
    hit = _cache.get(ip)
    if hit is not None:
        return hit
    out = {}
    try:
        city = _reader("city")
        rec = city.get(ip) if city else None
        if isinstance(rec, dict):
            country = rec.get("country") or rec.get("registered_country") or {}
            loc = rec.get("location") if isinstance(rec.get("location"), dict) else {}
            subs = rec.get("subdivisions") if isinstance(rec.get("subdivisions"), list) else []
            out.update({
                "cc": (country.get("iso_code") or "") if isinstance(country, dict) else "",
                "country": _en(country),
                "city": _en(rec.get("city")),
                "region": _en(subs[0]) if subs else "",
            })
            lat, lon = loc.get("latitude"), loc.get("longitude")
            if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                out["lat"], out["lon"] = round(float(lat), 3), round(float(lon), 3)
            if isinstance(loc.get("accuracy_radius"), int):
                out["radius"] = loc["accuracy_radius"]
        asn = _reader("asn")
        arec = asn.get(ip) if asn else None
        if isinstance(arec, dict):
            if arec.get("autonomous_system_number"):
                out["asn"] = int(arec["autonomous_system_number"])
            out["org"] = str(arec.get("autonomous_system_organization") or "")
    except (ValueError, MMDBError, IndexError, TypeError) as exc:
        log.debug("geoip lookup %s failed: %s", ip, exc)
        out = {}
    with _lock:
        if len(_cache) >= _CACHE_MAX:
            _cache.clear()
        _cache[ip] = out
    return out


def status():
    """What the dashboard shows about the databases (and the attribution the
    DB-IP Lite licence requires)."""
    out = {}
    for kind in ("city", "asn"):
        r = _reader(kind)
        out[kind] = ({"path": str(_db_path(kind)), "type": r.database_type,
                      "built": r.build_epoch} if r else
                     {"path": str(_db_path(kind)), "error": _errors.get(kind, "not installed")})
    types = " ".join(v.get("type", "") for v in out.values()).lower()
    out["attribution"] = ("dbip" if "dbip" in types or "db-ip" in types else
                          "maxmind" if "geolite" in types or "geoip2" in types else "")
    out["auto_update"] = config.GEOIP_AUTO_UPDATE
    return out


# ---- DB-IP Lite auto-download --------------------------------------------
DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
_MAX_GZ = 200 * 1024 * 1024
_MAX_RAW = 600 * 1024 * 1024
_STATE = "state.json"


def _months(now):
    """This month and last month as YYYY-MM (a new month's file appears a few
    days in, so the previous one is the fallback)."""
    t = time.gmtime(now)
    y, m = t.tm_year, t.tm_mon
    py, pm = (y, m - 1) if m > 1 else (y - 1, 12)
    return [f"{y:04d}-{m:02d}", f"{py:04d}-{pm:02d}"]


def _managed(kind):
    """Only files secwatch put there itself are auto-updated — never a GeoLite2
    database (or anything else) the operator pointed geoip.*_db at."""
    return _db_path(kind) == Path(config.GEOIP_DIR) / f"dbip-{kind}-lite.mmdb"


def _download(kind, month, dest):
    url = DBIP_URL.format(kind=kind, month=month)
    req = urllib.request.Request(url, headers={"User-Agent": f"secwatch/{__version__}"})
    part = dest.with_name(dest.name + ".part")
    gz_part = dest.with_name(dest.name + ".gz.part")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(gz_part, "wb") as out:
            total = 0
            while chunk := resp.read(1 << 20):
                total += len(chunk)
                if total > _MAX_GZ:
                    raise MMDBError("download larger than expected")
                out.write(chunk)
        with gzip.open(gz_part, "rb") as src, open(part, "wb") as out:
            total = 0
            while chunk := src.read(1 << 20):
                total += len(chunk)
                if total > _MAX_RAW:
                    raise MMDBError("decompressed database larger than expected")
                out.write(chunk)
        r = Reader(part)                      # validate before it goes live
        want = "city" if kind == "city" else "asn"
        if want not in r.database_type.lower():
            raise MMDBError(f"unexpected database type {r.database_type!r}")
        del r
        part.replace(dest)
        return True
    finally:
        for p in (part, gz_part):
            try:
                p.unlink()
            except OSError:
                pass


def refresh(now=None):
    """Fetch this month's DB-IP Lite databases if we don't have them yet.
    Blocking (run in a thread); best-effort; returns {kind: month|error}."""
    if not config.GEOIP_AUTO_UPDATE:
        return {}
    now = now or time.time()
    d = Path(config.GEOIP_DIR)
    d.mkdir(parents=True, exist_ok=True)
    state_file = d / _STATE
    try:
        state = json.loads(state_file.read_text())
    except (OSError, ValueError):
        state = {}
    result = {}
    months = _months(now)
    for kind in ("city", "asn"):
        if not _managed(kind):
            continue
        dest = _db_path(kind)
        have = state.get(kind)
        if dest.exists() and have == months[0]:
            continue
        # Last month's file is fine to keep until this month's is published.
        if dest.exists() and have == months[1] and now - state.get(f"{kind}_tried", 0) < 86400:
            continue
        state[f"{kind}_tried"] = now
        for month in months:
            if dest.exists() and have == month:
                break                         # already on the newest available
            try:
                _download(kind, month, dest)
                state[kind] = month
                result[kind] = month
                log.info("geoip: installed DB-IP Lite %s %s", kind, month)
                break
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    result[kind] = f"HTTP {exc.code}"
                    break
            except (OSError, MMDBError, EOFError) as exc:
                result[kind] = str(exc)[:200]
                log.warning("geoip: %s download failed: %s", kind, exc)
                break
    try:
        tmp = state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        tmp.replace(state_file)
    except OSError:
        pass
    return result

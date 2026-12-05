#!/usr/bin/env python3
"""Build secwatch/static/world.json — the country outlines the threat map draws.

Source: Natural Earth 1:110m Admin 0 – Countries (public domain,
https://www.naturalearthdata.com/). Download the GeoJSON once, then:

    curl -fsSLO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson
    python3 tools/build_world.py ne_110m_admin_0_countries.geojson secwatch/static/world.json

Output is deliberately tiny and dependency-free for the browser: one entry per
country with its ISO 3166-1 alpha-2 code (what GeoIP databases return), a name,
and its rings as flat [lon*10, lat*10, ...] integer arrays (0.1° is finer than
the 1:110m source). Antarctica is dropped: nothing attacks from there, and it
wastes a fifth of the map's height.
"""
import json
import sys


def ring(coords):
    flat = []
    last = None
    for lon, lat in coords:
        pt = (round(lon * 10), round(lat * 10))
        if pt != last:                      # quantising merges near-duplicate vertices
            flat.extend(pt)
            last = pt
    return flat


def main(src, dst):
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    out = []
    for feat in data["features"]:
        p = feat["properties"]
        code = p.get("ISO_A2_EH") or p.get("ISO_A2") or ""
        if code == "AQ":
            continue
        if code in ("-99", ""):
            code = ""                       # disputed areas: drawn, never highlighted
        geom = feat["geometry"]
        polys = geom["coordinates"] if geom["type"] == "MultiPolygon" else [geom["coordinates"]]
        rings = [ring(r) for poly in polys for r in poly]
        out.append({"c": code, "n": p.get("NAME") or p.get("ADMIN") or "",
                    "r": [r for r in rings if len(r) >= 6]})
    out.sort(key=lambda x: x["c"])
    doc = {"source": "Natural Earth 1:110m Admin 0 - Countries (public domain)",
           "scale": 10, "countries": out}
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(doc, f, separators=(",", ":"))
    print(f"wrote {dst}: {len(out)} countries")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: build_world.py <ne_110m_admin_0_countries.geojson> <out.json>")
    main(sys.argv[1], sys.argv[2])

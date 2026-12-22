"""Convert Natural Earth admin-0 country GeoJSON into the app's compact map file.

Usage: python -I convert.py <input.geojson> <output.json> <scale label> <version>

The output keeps only what the map draws: the ISO 3166-1 alpha-2 code, the name, a label point
and the outlines, with coordinates rounded to 0.01 degree and stored as integers. Natural Earth
data is in the public domain (https://www.naturalearthdata.com/about/terms-of-use/).
"""
import json
import sys


def ring(coords):
    out = []
    last = None
    for lon, lat, *_ in coords:
        p = (round(lon * 100), round(lat * 100))
        if p != last:
            out.extend(p)
            last = p
    return out if len(out) >= 6 else None


def main(src, dst, scale, version):
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    countries = []
    for feature in data["features"]:
        props = feature["properties"]
        code = next((props.get(k) for k in ("ISO_A2_EH", "ISO_A2") if props.get(k) and props.get(k) != "-99"), "")
        geometry = feature["geometry"]
        polygons = geometry["coordinates"] if geometry["type"] == "MultiPolygon" else [geometry["coordinates"]]
        rings = [r for polygon in polygons for r in (ring(x) for x in polygon) if r]
        countries.append({
            "c": code,
            "n": props.get("NAME_LONG") or props.get("NAME") or code,
            "lx": round(props.get("LABEL_X", 0) * 100),
            "ly": round(props.get("LABEL_Y", 0) * 100),
            "p": rings,
        })
    countries.sort(key=lambda c: c["n"])
    out = {"source": f"Natural Earth {version}, admin 0 countries, {scale}. Public domain.", "countries": countries}
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    main(*sys.argv[1:5])

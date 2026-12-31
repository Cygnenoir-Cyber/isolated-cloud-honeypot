"""Console data layer: queries, internal JSON API, world map, region table."""

from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET

import pytest

from honeypot.console import api, queries, regions, worldmap
from honeypot.store import Store

NOW = time.time()
HOSTILE_PATH = "/<script>alert(1)</script>"
HOSTILE_UA = 'Mozilla "x" \'y\' </svg><script>alert(2)</script>'
LONG_QUERY = "q=" + "A" * 4096
NON_UTF8 = b"/\xff\xfe\x80bad".decode("latin-1")  # how raw bytes reach the store


def _ensure_schema(store):
    """Task 1 adds these to Store; create them here until that code is merged
    so these tests run in either tree (no-ops once the real schema exists)."""
    store._exec("CREATE TABLE IF NOT EXISTS ip_geo (ip TEXT PRIMARY KEY, country_code TEXT, "
                "country_name TEXT, city TEXT, lat REAL, lon REAL, asn INTEGER, as_org TEXT, "
                "looked_up REAL NOT NULL)")
    store._exec("CREATE TABLE IF NOT EXISTS ip_intel (ip TEXT PRIMARY KEY, score INTEGER, "
                "total_reports INTEGER, distinct_users INTEGER, last_reported TEXT, isp TEXT, "
                "usage_type TEXT, domain TEXT, country_code TEXT, is_tor INTEGER, "
                "is_whitelisted INTEGER, checked_at REAL NOT NULL)")
    cols = [r["name"] for r in store._query("PRAGMA table_info(requests)")]
    if "operator" not in cols:
        store._exec("ALTER TABLE requests ADD COLUMN operator INTEGER NOT NULL DEFAULT 0")
    if not hasattr(store, "query"):
        store.query = lambda sql, args=(): [dict(r) for r in store._query(sql, tuple(args))]


@pytest.fixture
def store():
    s = Store(":memory:")
    _ensure_schema(s)
    yield s
    s.close()


class FakeCfg:
    region = "ap-south-1"


class FakeApp:
    cfg = FakeCfg()


def add(store, ip="198.51.100.7", ts=None, operator=0, **kw):
    row = {"ts": NOW - 60 if ts is None else ts, "listener": "https", "src_ip": ip,
           "src_port": 40000, "method": "GET", "path": "/", "query": None, "route": "/",
           "status": 200, "user_agent": "curl/8.0", "ua_class": "script",
           "ua_family": "curl", "ja4": "t13d1516h2_aaaa_bbbb", "ja3_hash": "abc",
           "auth": "none", "operator": operator}
    row.update(kw)
    rid = store.add_request(row)
    store._exec("UPDATE requests SET operator = ? WHERE id = ?", (operator, rid))
    return rid


def geo(store, ip, cc, name, city, lat, lon, asn=64500, org="Example Net"):
    store._exec("INSERT OR REPLACE INTO ip_geo (ip, country_code, country_name, city, lat, lon, "
                "asn, as_org, looked_up) VALUES (?,?,?,?,?,?,?,?,?)",
                (ip, cc, name, city, lat, lon, asn, org, NOW))


def intel(store, ip, score):
    store._exec("INSERT OR REPLACE INTO ip_intel (ip, score, total_reports, distinct_users, "
                "last_reported, isp, usage_type, domain, country_code, is_tor, is_whitelisted, "
                "checked_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (ip, score, 3, 2, "2026-12-16T00:00:00+00:00", "Example ISP", "Data Center",
                 "example.net", "DE", 0, 0, NOW))


def fixed_data(store):
    geo(store, "198.51.100.7", "DE", "Germany", "Frankfurt", 50.11, 8.68)
    geo(store, "203.0.113.9", "US", "United States", "Ashburn", 39.04, -77.49)
    geo(store, "192.0.2.5", "BR", "Brazil", "Sao Paulo", -23.55, -46.63)
    intel(store, "198.51.100.7", 90)
    intel(store, "203.0.113.9", 40)
    for _ in range(5):
        add(store, "198.51.100.7", ua_class="scanner")
    for _ in range(3):
        add(store, "203.0.113.9", method="POST", route="/login", path="/login",
            attempted_user="admin", status=401)
    add(store, "203.0.113.9", method="POST", route="/login", path="/login", status=429)
    add(store, "192.0.2.5", canary="replayed", auth="forged", ua_class="browser")
    add(store, "2001:db8::50")  # no location
    add(store, "198.51.100.200", operator=1, path="/console")  # operator, excluded


# -- validation ---------------------------------------------------------------
def test_validate_range():
    for name, secs in (("1h", 3600), ("24h", 86400), ("7d", 604800), ("30d", 2592000)):
        since, until = queries.validate_range(name, now=1000000.0)
        assert until == 1000000.0 and until - since == secs
    assert queries.validate_range(None, now=100000.0) == (100000.0 - 86400, 100000.0)
    for bad in ("2d", "", "24H", "1h ", "7d\n", "30", "-1h"):
        with pytest.raises(ValueError):
            queries.validate_range(bad)


def test_validate_filters():
    good = {"class": "scanner", "status": "404", "method": "OPTIONS", "band": "high",
            "country": "NL"}
    assert queries.validate_filters(good) == good
    for bad in ({"band": "red"}, {"status": "20"}, {"status": "2000"}, {"method": "get"},
                {"method": "GE"}, {"method": "PROPFINDX"}, {"country": "usa"},
                {"country": "us"}, {"class": "hacker"}, {"ip": "1.2.3.4"}, {"q": "x"},
                {"status": "40\n"}):
        with pytest.raises(ValueError):
            queries.validate_filters(bad)


def test_normalize_ip():
    assert queries.normalize_ip("::ffff:203.0.113.7") == "203.0.113.7"
    assert queries.normalize_ip("2001:0db8:0000::1") == "2001:db8::1"
    assert queries.normalize_ip("198.51.100.7") == "198.51.100.7"
    for bad in ("1.2.3", "fe80::1%eth0", "10.0.0.0/8", " 1.2.3.4", "1.2.3.4 ", "",
                "<script>", "a" * 100, None):
        with pytest.raises(ValueError):
            queries.normalize_ip(bad)


def test_band_boundaries():
    assert [queries.band(s) for s in (100, 75, 74, 25, 24, 0, None, -1)] == \
        ["high", "high", "medium", "medium", "low", "low", "unknown", "unknown"]


# -- queries ------------------------------------------------------------------
def test_summary_counts_series_and_mix(store):
    fixed_data(store)
    s = queries.summary(store, NOW - 86400, NOW + 1)
    assert s["requests"] == 11
    assert s["unique_ips"] == 4
    assert s["countries"] == 3
    assert s["flagged"] == 1
    assert s["canary_replays"] == 1
    assert s["login_attempts"] == 4
    assert s["logins_locked"] == 1
    assert s["location_unknown"] == 1
    for metric in ("requests", "unique_ips", "countries", "flagged", "canary_replays",
                   "login_attempts"):
        assert len(s["series"][metric]) == 12
    assert sum(s["series"]["requests"]) == 11
    assert s["series"]["requests"][-1] == 11
    assert s["top_countries"][0] == ("DE", "Germany", 5)
    assert dict(s["client_mix"]) == {"scanner": 5, "script": 5, "browser": 1}


def test_operator_rows_excluded(store):
    fixed_data(store)
    s = queries.summary(store, NOW - 86400, NOW + 1)
    assert s["requests"] == 11
    rows = queries.requests(store, 0, 200, {})
    assert all(r["path"] != "/console" for r in rows) and len(rows) == 11
    assert queries.ip_profile(store, "198.51.100.200")["requests"] == 0
    geo(store, "198.51.100.200", "FR", "France", "Paris", 48.86, 2.35)
    assert all(p["country"] != "FR" for p in queries.map_points(store, NOW - 86400))


def test_requests_order_paging_and_filters(store):
    fixed_data(store)
    rows = queries.requests(store, 0, 200, {})
    ids = [r["id"] for r in rows]
    assert ids == sorted(ids, reverse=True)
    newest = ids[0]
    assert queries.requests(store, newest, 50, {}) == []
    assert [r["id"] for r in queries.requests(store, 0, 3, {})] == ids[:3]
    assert [r["id"] for r in queries.requests(store, 0, 200, {}, before_id=ids[2])] == ids[3:]
    assert {r["ip"] for r in queries.requests(store, 0, 200, {"band": "high"})} == \
        {"198.51.100.7"}
    assert {r["ip"] for r in queries.requests(store, 0, 200, {"band": "medium"})} == \
        {"203.0.113.9"}
    assert {r["ip"] for r in queries.requests(store, 0, 200, {"band": "unknown"})} == \
        {"192.0.2.5", "2001:db8::50"}
    assert queries.requests(store, 0, 200, {"band": "low"}) == []
    assert len(queries.requests(store, 0, 200, {"country": "US"})) == 4
    assert len(queries.requests(store, 0, 200, {"status": "429"})) == 1
    assert len(queries.requests(store, 0, 200, {"method": "POST", "class": "script"})) == 4
    assert len(queries.requests(store, 0, 200, {"class": "scanner"})) == 5
    row = queries.requests(store, 0, 200, {"band": "high"})[0]
    assert row["country_code"] == "DE" and row["score"] == 90 and row["band"] == "high"
    for _ in range(250):
        add(store)
    assert len(queries.requests(store, 0, 1000, {})) == 200
    with pytest.raises(ValueError):
        queries.requests(store, 0, 10, {"band": "red"})


def test_map_points_buckets(store):
    fixed_data(store)
    geo(store, "198.51.100.8", "DE", "Germany", "Offenbach", 50.2, 8.8)  # same 1 degree cell
    intel(store, "198.51.100.8", 20)
    add(store, "198.51.100.8")
    pts = queries.map_points(store, NOW - 86400)
    assert len(pts) == 3
    top = pts[0]
    assert (top["lat"], top["lon"], top["count"], top["worst_score"]) == (50, 9, 6, 90)
    assert top["country"] == "DE" and top["label"] == "Frankfurt, Germany"
    assert top["band"] == "high"
    us = next(p for p in pts if p["country"] == "US")
    assert (us["count"], us["worst_score"], us["band"]) == (4, 40, "medium")
    br = next(p for p in pts if p["country"] == "BR")
    assert br["worst_score"] is None and br["band"] == "unknown"
    assert queries.location_unknown(store, NOW - 86400) == 1
    assert queries.map_points(store, NOW + 10) == []


# -- world map ----------------------------------------------------------------
def test_render_map_points_and_colours(store):
    fixed_data(store)
    svg = worldmap.render(queries.map_points(store, NOW - 86400), "eu-north-1")
    root = ET.fromstring(svg)  # well formed XML
    ns = "{http://www.w3.org/2000/svg}"
    links = root.findall(ns + "a")
    assert len(links) == 3
    hrefs = sorted(a.get("href") for a in links)
    assert hrefs == ["/console/feed?country=BR", "/console/feed?country=DE",
                     "/console/feed?country=US"]
    de = next(a for a in links if a.get("href").endswith("DE"))
    assert de.find(ns + "title").text == "Frankfurt, Germany: 5 requests, worst score 90"
    assert {c.get("fill") for c in de.findall(ns + "circle")} == {"#dc2626"}
    us = next(a for a in links if a.get("href").endswith("US"))
    assert {c.get("fill") for c in us.findall(ns + "circle")} == {"#d97706"}
    br = next(a for a in links if a.get("href").endswith("BR"))
    assert {c.get("fill") for c in br.findall(ns + "circle")} == {"#94a3b8"}
    assert "worst" not in br.find(ns + "title").text
    assert len(root.findall(".//" + ns + "path[@class='arc']")) == 3
    assert "honeypot, eu-north-1" in svg
    assert "style=" not in svg and not re.search(r"\son\w+=", svg) and "<script" not in svg


def test_render_caps_arcs_and_handles_unknown_region():
    pts = [{"lat": float(i % 60), "lon": float(i * 3 - 170), "count": 100 - i,
            "worst_score": 80, "label": f"P{i}", "country": "US"} for i in range(50)]
    svg = worldmap.render(pts, "us-east-1")
    assert svg.count('class="arc"') == 30
    assert svg.count('<a class="pt"') == 50
    no_hp = worldmap.render(pts, "mars-north-1")
    assert 'class="arc"' not in no_hp and 'class="hp"' not in no_hp
    ET.fromstring(no_hp)


def test_land_grid_shape():
    assert len(worldmap.LAND_ROWS) >= 50
    assert {len(r) for r in worldmap.LAND_ROWS} == {144}
    assert set("".join(worldmap.LAND_ROWS)) == {"#", "."}
    land = sum(r.count("#") for r in worldmap.LAND_ROWS)
    assert 1500 < land < 3500  # about a third of the cropped globe


def test_regions_cover_commercial_regions():
    rx = re.compile(r"\A[a-z]{2}-[a-z]+-[0-9]\Z")
    for name, (lat, lon) in regions.COORDS.items():
        assert rx.match(name), name
        assert -90 <= lat <= 90 and -180 <= lon <= 180
    for name in ("us-east-1", "us-west-2", "eu-west-1", "eu-north-1", "ap-south-1",
                 "ap-southeast-2", "sa-east-1", "af-south-1", "me-central-1", "ca-central-1",
                 "il-central-1", "mx-central-1", "ap-southeast-5", "ap-east-2"):
        assert name in regions.COORDS, name


# -- Review Focus 1: hostile strings ----------------------------------------
def test_attacker_strings_escaped(store):
    ip = "198.51.100.66"
    geo(store, ip, "NL", 'Nether<b>"lands"</b>', "</title><script>x</script>\x01", 52.37, 4.9)
    intel(store, ip, 99)
    add(store, ip, path=HOSTILE_PATH, user_agent=HOSTILE_UA, query=LONG_QUERY)
    add(store, ip, path=NON_UTF8, user_agent="\x00\x07ctl")

    svg = worldmap.render(queries.map_points(store, NOW - 86400), "ap-south-1")
    ET.fromstring(svg)
    assert "<script" not in svg and "<b>" not in svg
    assert svg.count("</svg>") == 1 and svg.endswith("</svg>")
    assert "&lt;/title&gt;&lt;script&gt;" in svg

    status, body = api.handle(store, FakeApp(), "requests", {}, None)
    assert status == 200
    raw = api.to_json(body)
    assert b"<" not in raw and b">" not in raw
    back = json.loads(raw)
    paths = {r["path"] for r in back["rows"]}
    assert HOSTILE_PATH in paths and NON_UTF8 in paths
    hostile = next(r for r in back["rows"] if r["path"] == HOSTILE_PATH)
    assert hostile["user_agent"] == HOSTILE_UA
    assert len(hostile["query"]) == queries.MAX_TEXT

    status, body = api.handle(store, FakeApp(), "ip", {}, ip)
    assert status == 200 and body["requests"] == 2
    assert b"<script" not in api.to_json(body)


# -- Review Focus 2: empty store --------------------------------------------
def test_empty_store_everything_works(store):
    s = queries.summary(store, NOW - 3600, NOW)
    assert s["requests"] == 0 and s["series"]["requests"] == [0] * 12
    assert s["top_countries"] == [] and s["client_mix"] == []
    assert queries.requests(store, 0, 50, {}) == []
    assert queries.map_points(store, NOW - 3600) == []
    p = queries.ip_profile(store, "192.0.2.1")
    assert p["requests"] == 0 and p["geo"] is None and p["intel"] is None
    assert p["band"] == "unknown" and p["recent"] == [] and p["series"] == [0] * 12
    ET.fromstring(worldmap.render([], "ap-south-1"))
    ET.fromstring(worldmap.render([], ""))
    for name, params, ip in (("summary", {}, None), ("summary", {"range": "30d"}, None),
                             ("requests", {}, None), ("map", {"range": "1h"}, None),
                             ("ip", {}, "2001:db8::1")):
        status, body = api.handle(store, FakeApp(), name, params, ip)
        assert status == 200, name
        json.loads(api.to_json(body))
    # a fresh instance may have no config region at all
    status, body = api.handle(store, object(), "map", {}, None)
    assert status == 200 and body["honeypot"] is None


def test_intel_status_route(store):
    pytest.importorskip("honeypot.intel")  # Task 1 module; runs after the merge
    status, body = api.handle(store, FakeApp(), "intel_status", {}, None)
    assert status == 200 and isinstance(body, dict)
    assert api.handle(store, FakeApp(), "intel_status", {"x": "1"}, None)[0] == 400


# -- Review Focus 3: IPv6 and IPv4-mapped -----------------------------------
def test_ipv6_and_mapped(store):
    geo(store, "203.0.113.7", "SG", "Singapore", "Singapore", 1.35, 103.82)
    intel(store, "203.0.113.7", 80)
    add(store, "::ffff:203.0.113.7", path="/mapped")
    add(store, "203.0.113.7", path="/plain")
    add(store, "2001:db8::1", path="/v6")

    mapped = queries.ip_profile(store, "::ffff:203.0.113.7")
    plain = queries.ip_profile(store, "203.0.113.7")
    assert mapped["ip"] == "203.0.113.7" and mapped["requests"] == 2
    assert mapped["requests"] == plain["requests"]
    assert mapped["geo"]["country_code"] == "SG" and mapped["intel"]["score"] == 80
    assert {r["path"] for r in mapped["recent"]} == {"/mapped", "/plain"}
    assert all(r["ip"] == "203.0.113.7" for r in mapped["recent"])

    v6 = queries.ip_profile(store, "2001:0db8::0001")
    assert v6["ip"] == "2001:db8::1" and v6["requests"] == 1 and v6["version"] == 6

    pts = queries.map_points(store, NOW - 86400)
    assert len(pts) == 1 and pts[0]["count"] == 2 and pts[0]["country"] == "SG"
    s = queries.summary(store, NOW - 86400, NOW + 1)
    assert s["unique_ips"] == 2 and s["flagged"] == 1 and s["location_unknown"] == 1
    high = queries.requests(store, 0, 50, {"band": "high"})
    assert {r["path"] for r in high} == {"/mapped", "/plain"}

    assert api.handle(store, FakeApp(), "ip", {}, "2001:db8::1")[0] == 200
    status, body = api.handle(store, FakeApp(), "ip", {}, "::ffff:203.0.113.7")
    assert status == 200 and body["ip"] == "203.0.113.7"


# -- API input rules --------------------------------------------------------
def test_api_bad_params_400(store):
    app = FakeApp()
    cases = [
        ("summary", {"range": "2d"}, None),
        ("summary", {"range": "<script>"}, None),
        ("summary", {"evil": "1"}, None),
        ("map", {"range": "24h", "x": "1"}, None),
        ("requests", {"band": "red"}, None),
        ("requests", {"after": "abc"}, None),
        ("requests", {"after": "-1"}, None),
        ("requests", {"limit": "0"}, None),
        ("requests", {"limit": "1e3"}, None),
        ("requests", {"country": "<b>"}, None),
        ("requests", {"search": "x"}, None),
        ("ip", {}, "not-an-ip"),
        ("ip", {}, "fe80::1%eth0"),
        ("ip", {}, "<script>alert(1)</script>"),
        ("ip", {"x": "1"}, "192.0.2.1"),
        ("ip", {}, None),
    ]
    for name, params, ip in cases:
        status, body = api.handle(store, app, name, params, ip)
        assert (status, body) == (400, {"error": "bad_request"}), (name, params, ip)
    assert api.handle(store, app, "nope", {}, None) == (404, {"error": "not_found"})


def test_api_shapes(store):
    fixed_data(store)
    app = FakeApp()
    status, body = api.handle(store, app, "summary", {"range": "7d"}, None)
    assert status == 200 and body["range"] == "7d" and body["requests"] == 11
    status, body = api.handle(store, app, "requests", {"limit": "500"}, None)
    assert status == 200 and len(body["rows"]) == 11
    assert body["last_id"] == body["rows"][0]["id"]
    status, again = api.handle(store, app, "requests", {"after": str(body["last_id"])}, None)
    assert again == {"rows": [], "last_id": body["last_id"]}
    status, body = api.handle(store, app, "map", {}, None)
    assert status == 200 and body["range"] == "24h" and len(body["points"]) == 3
    assert body["honeypot"] == {"region": "ap-south-1", "lat": 19.08, "lon": 72.88}
    assert body["location_unknown"] == 1


def test_worldmap_clean_strips_characters_invalid_in_xml():
    bad = "".join(chr(c) for c in [*list(range(9)), 11, 12, *list(range(14, 32)), 127, 65534, 65535])
    assert worldmap._clean(bad) == "?" * len(bad)
    keep = "Tab\there\nline\r S\u00e3o Paulo \u6771\u4eac ~ A-z"
    assert worldmap._clean(keep) == keep


@pytest.mark.parametrize(("since", "until"), [(float("nan"), 1), (1, float("nan")), (2, 1), (1, 1)])
def test_bad_time_windows_are_refused(since, until):
    with pytest.raises(ValueError, match="bad window"):
        queries._check_window(since, until)
    assert queries._check_window(1, 2) == (1.0, 2.0)

from __future__ import annotations

import datetime
import gzip
import io
import os
import urllib.error

import pytest

from honeypot import geo, mmdb
from scripts import geo_db
from tests import mmdb_writer

CITY_NETS = [
    ("203.0.113.0/24", {"country": {"iso_code": "AU", "names": {"en": "Australia"}},
                        "city": {"names": {"en": "Sydney"}},
                        "location": {"latitude": -33.87, "longitude": 151.21}}),
    ("2001:db8::/32", {"country": {"iso_code": "DE", "names": {"en": "Germany"}},
                       "city": {"names": {"en": "Berlin"}},
                       "location": {"latitude": 52.52, "longitude": 13.4}}),
    ("8.8.8.0/24", {"country": {"iso_code": "US", "names": {"en": "United States"}},
                    "city": {"names": {"en": "Mountain View"}},
                    "location": {"latitude": 37.4, "longitude": -122.08}}),
    ("1.1.1.0/24", {"country": {"iso_code": "AU", "names": {"en": "Australia"}},
                    "location": {"latitude": -27.47, "longitude": 153.02}}),
    ("2606:4700::/32", {"country": {"iso_code": "US", "names": {"en": "United States"}}}),
]
ASN_NETS = [
    ("8.8.8.0/24", {"autonomous_system_number": 15169,
                    "autonomous_system_organization": "Google LLC"}),
    ("1.1.1.0/24", {"autonomous_system_number": 13335,
                    "autonomous_system_organization": "Cloudflare, Inc."}),
]


def write(tmp_path, name, nets, **kw):
    p = tmp_path / name
    p.write_bytes(mmdb_writer.build(nets, **kw))
    return str(p)


def test_reader_ipv4_ipv6_and_mapped(tmp_path):
    r = mmdb.Reader(write(tmp_path, "c.mmdb", CITY_NETS))
    assert r.get("203.0.113.9")["city"]["names"]["en"] == "Sydney"
    assert r.get("203.0.113.9")["location"]["latitude"] == pytest.approx(-33.87)
    assert r.get("2001:db8::1")["country"]["iso_code"] == "DE"
    assert r.get("::ffff:203.0.113.7")["country"]["iso_code"] == "AU"
    assert r.get("203.0.114.1") is None
    assert r.get("2001:db9::1") is None
    with pytest.raises(ValueError):
        r.get("not an ip")
    r.close()


def test_reader_ipv4_only_tree(tmp_path):
    r = mmdb.Reader(write(tmp_path, "v4.mmdb", CITY_NETS[:1] + CITY_NETS[2:4], ip_version=4))
    assert r.get("8.8.8.8")["country"]["iso_code"] == "US"
    assert r.get("2001:db8::1") is None
    r.close()


@pytest.mark.parametrize("size", [24, 28, 32])
def test_reader_record_sizes_24_28_32(tmp_path, size):
    rec = {"s": "x" * 40, "n": 70000, "big": 2 ** 40, "neg": -5, "ok": True, "no": False,
           "l": [1, 2, "x" * 300], "d": 1.5, "zero": 0}
    r = mmdb.Reader(write(tmp_path, "r.mmdb", CITY_NETS + [("198.51.100.0/24", rec)],
                          record_size=size))
    assert r.record_size == size
    got = r.get("198.51.100.1")
    assert got == rec
    assert r.get("8.8.8.8")["city"]["names"]["en"] == "Mountain View"
    r.close()


def test_reader_rejects_garbage(tmp_path):
    p = tmp_path / "bad.mmdb"
    p.write_bytes(b"not a database")
    with pytest.raises(ValueError):
        mmdb.Reader(str(p))
    p.write_bytes(b"")
    with pytest.raises(ValueError):
        mmdb.Reader(str(p))


def make_geo(tmp_path):
    return geo.Geo(write(tmp_path, "c.mmdb", CITY_NETS), write(tmp_path, "a.mmdb", ASN_NETS))


def test_geo_lookup_fields_and_mapped_ipv4(tmp_path):
    g = make_geo(tmp_path)
    rec = g.lookup("8.8.8.8")
    assert rec == {"country_code": "US", "country_name": "United States",
                   "city": "Mountain View", "lat": pytest.approx(37.4),
                   "lon": pytest.approx(-122.08), "asn": 15169, "as_org": "Google LLC"}
    assert g.lookup("::ffff:8.8.8.8") == rec
    v6 = g.lookup("2606:4700::1")
    assert v6["country_code"] == "US" and v6["asn"] is None and v6["city"] is None
    assert g.lookup("9.9.9.9") is None
    g.close()


def test_geo_skips_private_and_caches(tmp_path):
    g = make_geo(tmp_path)
    for ip in ("10.0.0.1", "127.0.0.1", "169.254.1.1", "192.168.1.1", "224.0.0.1",
               "240.0.0.1", "0.0.0.0", "::1", "fe80::1", "ff02::1", "::", "::ffff:10.0.0.1",
               "203.0.113.5", "garbage", ""):
        assert g.lookup(ip) is None, ip
    calls = []
    real = g._lookup
    g._lookup = lambda ip: (calls.append(ip), real(ip))[1]
    g.lookup("8.8.8.8")
    g.lookup("8.8.8.8")
    g.lookup("::ffff:8.8.8.8")
    assert calls == ["8.8.8.8"]
    for i in range(geo.CACHE_SIZE + 10):
        g.lookup("9.%d.%d.%d" % (i >> 16 & 255, i >> 8 & 255, i & 255))
    assert len(g._cache) == geo.CACHE_SIZE
    g.close()


def test_geo_without_databases():
    g = geo.Geo("", "/does/not/exist.mmdb")
    assert g.lookup("8.8.8.8") is None


class FakeStore:
    def __init__(self, ips):
        self.ips = list(ips)
        self.rows = {}

    def ips_missing_geo(self, limit):
        return [i for i in self.ips if i not in self.rows][:limit]

    def upsert_geo(self, ip, rec, now):
        self.rows[ip] = (dict(rec), now)


def test_enrich_fills_ip_geo(tmp_path):
    g = make_geo(tmp_path)
    store = FakeStore(["8.8.8.8", "9.9.9.9", "2606:4700::5"])
    assert geo.enrich(store, g) == 3
    assert store.rows["8.8.8.8"][0]["country_code"] == "US"
    assert store.rows["9.9.9.9"][0] == dict.fromkeys(geo.KEYS)
    assert store.rows["8.8.8.8"][1] > 0
    assert geo.enrich(store, g) == 0
    store2 = FakeStore(["8.8.8.8", "1.1.1.1"])
    assert geo.enrich(store2, g, limit=1) == 1
    g.close()


class FakeAws:
    def __init__(self, existing=()):
        self.existing = set(existing)
        self.puts = []

    def ok(self, *args):
        assert args[:2] == ("s3api", "head-object")
        return args[args.index("--key") + 1] in self.existing

    def text(self, *args):
        assert args[:2] == ("s3api", "put-object")
        key = args[args.index("--key") + 1]
        body = args[args.index("--body") + 1]
        assert os.path.exists(body)
        self.puts.append(key)
        self.existing.add(key)
        return ""


class FakeOpener:
    def __init__(self, files, missing=()):
        self.files = files
        self.missing = set(missing)
        self.urls = []

    def __call__(self, req, timeout=None):
        assert timeout
        assert req.get_header("User-agent") == "isolated-cloud-honeypot-deploy"
        self.urls.append(req.full_url)
        if any(m in req.full_url for m in self.missing):
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
        kind = "city" if "-city-" in req.full_url else "asn"
        return io.BytesIO(gzip.compress(self.files[kind]))


def test_geo_db_month_fallback_and_skip_existing(tmp_path):
    files = {"city": mmdb_writer.build(CITY_NETS), "asn": mmdb_writer.build(ASN_NETS)}
    now = datetime.datetime(2026, 12, 1, 9, 0)
    opener = FakeOpener(files, missing=["2026-12"])
    aws = FakeAws(existing=["geo/dbip-asn-lite-2026-11.mmdb"])
    cache = str(tmp_path / "cache")
    city, asn = geo_db.ensure_geo_dbs(aws, "bkt", cache, now, opener=opener, say=lambda s: None)
    assert city == "geo/dbip-city-lite-2026-11.mmdb"
    assert asn == "geo/dbip-asn-lite-2026-11.mmdb"
    assert aws.puts == [city]
    assert opener.urls == [
        "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz",
        "https://download.db-ip.com/free/dbip-city-lite-2026-11.mmdb.gz",
        "https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz"]
    # a second run (December still unpublished) uploads nothing more
    opener2 = FakeOpener(files, missing=["2026-12"])
    assert geo_db.ensure_geo_dbs(aws, "bkt", cache, now, opener=opener2,
                                 say=lambda s: None) == (city, asn)
    assert len(aws.puts) == 1


def test_geo_db_current_month_and_year_rollover(tmp_path):
    files = {"city": mmdb_writer.build(CITY_NETS), "asn": mmdb_writer.build(ASN_NETS)}
    opener = FakeOpener(files)
    aws = FakeAws()
    now = datetime.datetime(2027, 1, 3)
    city, asn = geo_db.ensure_geo_dbs(aws, "b", str(tmp_path), now, opener=opener,
                                      say=lambda s: None)
    assert (city, asn) == ("geo/dbip-city-lite-2027-01.mmdb", "geo/dbip-asn-lite-2027-01.mmdb")
    both_missing = FakeOpener(files, missing=["2027-01", "2026-12"])
    with pytest.raises(geo_db.GeoDbError):
        geo_db.ensure_geo_dbs(FakeAws(), "b", str(tmp_path / "x"), now, opener=both_missing,
                              say=lambda s: None)


def test_geo_db_rejects_bad_download(tmp_path):
    files = {"city": b"junk", "asn": mmdb_writer.build(ASN_NETS)}
    with pytest.raises(geo_db.GeoDbError):
        geo_db.ensure_geo_dbs(FakeAws(), "b", str(tmp_path), datetime.datetime(2026, 12, 5),
                              opener=FakeOpener(files), say=lambda s: None)
    # a database that parses but does not know 1.1.1.1 is refused too
    files = {"city": mmdb_writer.build(CITY_NETS[:1]), "asn": files["asn"]}
    aws = FakeAws()
    with pytest.raises(geo_db.GeoDbError):
        geo_db.ensure_geo_dbs(aws, "b", str(tmp_path / "y"), datetime.datetime(2026, 12, 5),
                              opener=FakeOpener(files), say=lambda s: None)
    assert aws.puts == []


@pytest.mark.skipif(not os.environ.get("DBIP_CITY_MMDB"), reason="DBIP_CITY_MMDB not set")
def test_real_dbip_file_if_present():
    r = mmdb.Reader(os.environ["DBIP_CITY_MMDB"])
    assert r.get("1.1.1.1") is not None
    assert r.get("2606:4700:4700::1111") is not None
    assert r.get("8.8.8.8")["country"]["iso_code"]
    r.close()

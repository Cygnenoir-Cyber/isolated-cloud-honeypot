"""Offline IP location and network lookups from DB-IP Lite MMDB files."""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional

from . import mmdb

log = logging.getLogger("honeypot.geo")

CACHE_SIZE = 4096
KEYS = ("country_code", "country_name", "city", "lat", "lon", "asn", "as_org")


def _open(path: str) -> Optional[mmdb.Reader]:
    if not path:
        return None
    try:
        return mmdb.Reader(path)
    except (OSError, ValueError) as exc:
        log.warning("cannot open geo database %s: %s", path, exc)
        return None


def _name(node: Any) -> Optional[str]:
    if isinstance(node, dict):
        names = node.get("names")
        if isinstance(names, dict):
            value = names.get("en")
            if isinstance(value, str) and value:
                return value
    return None


def _num(value: Any) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def lookupable(ip: str) -> Optional[ipaddress._BaseAddress]:
    """The address to look up (IPv4-mapped unwrapped), or None for non-public ones."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_reserved or addr.is_unspecified):
        return None
    return addr


class Geo:
    def __init__(self, city_path: str, asn_path: str) -> None:
        self._city = _open(city_path)
        self._asn = _open(asn_path)
        self._cache: "OrderedDict[str, Optional[Dict[str, Any]]]" = OrderedDict()
        self._lock = threading.Lock()

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        addr = lookupable(ip)
        if addr is None:
            return None
        key = str(addr)
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
        rec = self._lookup(key)
        with self._lock:
            self._cache[key] = rec
            self._cache.move_to_end(key)
            while len(self._cache) > CACHE_SIZE:
                self._cache.popitem(last=False)
        return rec

    def _lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        out: Dict[str, Any] = dict.fromkeys(KEYS)
        found = False
        try:
            if self._city is not None:
                data = self._city.get(ip)
                if data:
                    found = True
                    country = data.get("country") or data.get("registered_country") or {}
                    code = country.get("iso_code") if isinstance(country, dict) else None
                    out["country_code"] = code if isinstance(code, str) else None
                    out["country_name"] = _name(country)
                    out["city"] = _name(data.get("city"))
                    loc = data.get("location")
                    if isinstance(loc, dict):
                        out["lat"] = _num(loc.get("latitude"))
                        out["lon"] = _num(loc.get("longitude"))
            if self._asn is not None:
                data = self._asn.get(ip)
                if data:
                    found = True
                    n = data.get("autonomous_system_number")
                    out["asn"] = int(n) if isinstance(n, int) and not isinstance(n, bool) else None
                    org = data.get("autonomous_system_organization")
                    out["as_org"] = org if isinstance(org, str) else None
        except (ValueError, IndexError, OSError) as exc:
            log.warning("geo lookup failed for %s: %s", ip, exc)
            return None
        return out if found else None

    def close(self) -> None:
        for reader in (self._city, self._asn):
            if reader is not None:
                reader.close()


def enrich(store: Any, geo: Any, limit: int = 500) -> int:
    """Fill ip_geo for IPs that have no row yet; return how many rows were written.

    An IP with no result still gets a row of empty values so it is not retried.
    """
    n = 0
    for ip in store.ips_missing_geo(limit):
        rec = geo.lookup(ip) or dict.fromkeys(KEYS)
        store.upsert_geo(ip, rec, time.time())
        n += 1
    return n

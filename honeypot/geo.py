"""Offline IP location and network lookups (DB-IP Lite MMDB files).

Task 4 implements this. Contract:
* Geo(city_path, asn_path) opens either database that is present (a missing
  or empty path just means no data of that kind); never raises on a bad file,
  it logs and behaves as if the file were absent.
* lookup(ip) returns None for private, reserved, unparsable or unknown
  addresses; IPv4-mapped IPv6 is looked up as its IPv4 form. Otherwise a dict
  with the ip_geo columns: country_code, country_name, city, lat, lon, asn,
  as_org (any of them may be None). Results are cached in memory (LRU).
* enrich(store, geo, limit) looks up store.ips_missing_geo(limit), writes each
  with store.upsert_geo(ip, rec, now) and returns how many it wrote.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class Geo:
    def __init__(self, city_path: str, asn_path: str) -> None:
        self.city_path = city_path
        self.asn_path = asn_path

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """Location and network of one public address, or None. Stub: None."""
        return None


def enrich(store: Any, geo: Optional[Geo], limit: int = 500) -> int:
    """Store locations for IPs that have none yet; returns rows written. Stub: 0."""
    return 0

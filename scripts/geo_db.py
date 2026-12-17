"""DB-IP Lite location databases for the honeypot (run by deploy.py).

Task 4 implements this. Contract of ensure_geo_dbs(aws, bucket, cache_dir, now):
for the month of `now` (falling back to the previous month early in a month)
make sure geo/dbip-city-lite-YYYY-MM.mmdb and geo/dbip-asn-lite-YYYY-MM.mmdb
are in the bucket: skip when aws.ok("s3api", "head-object", ...) finds them,
otherwise download from download.db-ip.com into cache_dir, verify they parse
(honeypot.mmdb.Reader) and upload with aws.text("s3api", "put-object", ...).
Returns (city_key, asn_key), or ("", "") when they could not be had (the
honeypot then runs without locations). Never raises for a download failure.
"""

from __future__ import annotations

import datetime
from typing import Any, Tuple


def ensure_geo_dbs(aws: Any, bucket: str, cache_dir: str, now: datetime.datetime) -> Tuple[str, str]:
    """Upload this month's location databases if needed. Stub: ("", "")."""
    return "", ""

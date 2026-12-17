"""Fetch the free DB-IP Lite city and ASN databases and put them in the bucket.

Runs on the operator's machine during deploy and update. The files are
published monthly under CC BY 4.0 at download.db-ip.com. Early in a month the
new file may not exist yet, so the previous month is tried on HTTP 404.
"""

from __future__ import annotations

import datetime
import gzip
import os
import shutil
import sys
import urllib.error
import urllib.request
from typing import Any, Callable, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from honeypot import mmdb  # noqa: E402

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"
USER_AGENT = "isolated-cloud-honeypot-deploy"
TIMEOUT = 120
KINDS = ("city", "asn")


class GeoDbError(Exception):
    pass


def _months(now: datetime.datetime) -> List[str]:
    first = now.replace(day=1)
    prev = first - datetime.timedelta(days=1)
    return [now.strftime("%Y-%m"), prev.strftime("%Y-%m")]


def _verify(path: str) -> None:
    try:
        reader = mmdb.Reader(path)
    except (OSError, ValueError) as exc:
        raise GeoDbError(f"{os.path.basename(path)} is not a readable MMDB file: {exc}")
    try:
        if reader.get("1.1.1.1") is None:
            raise GeoDbError(f"{os.path.basename(path)} has no answer for 1.1.1.1")
    except ValueError as exc:
        raise GeoDbError(f"{os.path.basename(path)} lookup failed: {exc}")
    finally:
        reader.close()


def _download(url: str, dest: str, opener: Callable[..., Any]) -> bool:
    """Download and gunzip `url` to `dest`. False on HTTP 404; GeoDbError otherwise."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp = dest + ".part"
    try:
        with opener(req, timeout=TIMEOUT) as resp, open(tmp + ".gz", "wb") as out:
            shutil.copyfileobj(resp, out)
        with gzip.open(tmp + ".gz", "rb") as src, open(tmp, "wb") as out:
            shutil.copyfileobj(src, out)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False
        raise GeoDbError(f"download of {url} failed: HTTP {exc.code}")
    except (urllib.error.URLError, OSError, EOFError) as exc:
        raise GeoDbError(f"download of {url} failed: {exc}")
    finally:
        if os.path.exists(tmp + ".gz"):
            os.remove(tmp + ".gz")
    try:
        _verify(tmp)
    except GeoDbError:
        os.remove(tmp)
        raise
    os.replace(tmp, dest)
    return True


def _one(aws: Any, bucket: str, cache_dir: str, kind: str, months: List[str],
         opener: Callable[..., Any], say: Callable[[str], None]) -> str:
    for ym in months:
        name = f"dbip-{kind}-lite-{ym}.mmdb"
        key = f"geo/{name}"
        if aws.ok("s3api", "head-object", "--bucket", bucket, "--key", key):
            say(f"   {key} already in the bucket")
            return key
        path = os.path.join(cache_dir, name)
        cached = False
        if os.path.exists(path):
            try:
                _verify(path)
                cached = True
            except GeoDbError:
                os.remove(path)
        if not cached:
            say(f"   downloading {name}")
            if not _download(URL.format(kind=kind, ym=ym), path, opener):
                say(f"   {name} is not published yet")
                continue
        aws.text("s3api", "put-object", "--bucket", bucket, "--key", key, "--body", path,
                 "--server-side-encryption", "AES256")
        say(f"   uploaded {key}")
        return key
    raise GeoDbError(f"no DB-IP {kind} database found for {' or '.join(months)}")


def ensure_geo_dbs(aws: Any, bucket: str, cache_dir: str, now: datetime.datetime,
                   opener: Optional[Callable[..., Any]] = None,
                   say: Callable[[str], None] = print) -> Tuple[str, str]:
    """Make sure both databases are in the bucket; return (city_key, asn_key)."""
    os.makedirs(cache_dir, exist_ok=True)
    opener = opener or urllib.request.urlopen
    months = _months(now)
    city = _one(aws, bucket, cache_dir, "city", months, opener, say)
    asn = _one(aws, bucket, cache_dir, "asn", months, opener, say)
    return city, asn

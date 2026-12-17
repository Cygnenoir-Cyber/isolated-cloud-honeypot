"""Instance side of the AbuseIPDB lookups.

The instance never talks to AbuseIPDB. It hands IPs to a Lambda through the
bucket (intel/pending/) and reads the results back (intel/results/,
intel/status.json). The key is written once to intel/config/ and never kept
anywhere else.
"""

import gzip
import inspect
import json
import re
from typing import Any, Dict, Optional

KEY_RE = re.compile(r"^[A-Za-z0-9]{40,128}$")
CONFIG_KEY = "intel/config/abuseipdb.json"
RESULTS_KEY = "intel/results/current.json.gz"
STATUS_KEY = "intel/status.json"
MAX_PENDING = 2000
DAY = 86400.0
META_STATUS = "intel_status"
RESULT_FIELDS = ("score", "total_reports", "distinct_users", "last_reported", "isp",
                 "usage_type", "domain", "country_code", "is_tor", "is_whitelisted", "checked_at")


def save_key(bucket, key_text: str, now: float) -> None:
    key = (key_text or "").strip()
    if not KEY_RE.match(key):
        raise ValueError("The key is not in the expected format.")
    body = json.dumps({"key": key, "saved_at": now}).encode("utf-8")
    bucket.put(CONFIG_KEY, body, "application/json")


def remove_key(bucket) -> None:
    bucket.delete(CONFIG_KEY)


def write_pending(store, bucket, instance_id: str, now: float) -> Optional[str]:
    rows = store.ips_for_intel(since=now - DAY, fresh_after=now - DAY)
    if not rows:
        return None
    ips = {ip: int(n) for ip, n in list(rows)[:MAX_PENDING]}
    key = "intel/pending/%s/%d.json" % (instance_id, int(now))
    bucket.put(key, json.dumps({"ips": ips}).encode("utf-8"), "application/json")
    return key


def _get_missing_ok(bucket, key: str, etag: Optional[str]):
    """bucket.get that treats 403 as missing where the bucket supports it.

    The instance role has s3:ListBucket only under captures/, so S3 answers a
    GET for a missing intel/ object with 403. Buckets without the missing_ok
    keyword (the local test bucket) already return None for missing keys."""
    try:
        params = inspect.signature(bucket.get).parameters
    except (TypeError, ValueError):
        params = {}
    if "missing_ok" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD
                                     for p in params.values()):
        return bucket.get(key, etag, missing_ok=True)
    return bucket.get(key, etag)


def sync_results(store, bucket, state: Dict[str, str]) -> int:
    count = 0
    got = _get_missing_ok(bucket, STATUS_KEY, state.get("status"))
    if got is not None:
        body, etag = got
        try:
            doc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            doc = None
        if isinstance(doc, dict):
            doc.pop("key", None)
            store.set_meta(META_STATUS, json.dumps(doc))
            state["status"] = etag
    got = _get_missing_ok(bucket, RESULTS_KEY, state.get("results"))
    if got is not None:
        body, etag = got
        try:
            doc = json.loads(gzip.decompress(body).decode("utf-8"))
        except (OSError, EOFError, ValueError, UnicodeDecodeError):
            return 0
        results = doc.get("results") if isinstance(doc, dict) else None
        if isinstance(results, dict):
            for ip, rec in results.items():
                if isinstance(rec, dict):
                    store.upsert_intel(ip, {k: rec.get(k) for k in RESULT_FIELDS})
                    count += 1
            state["results"] = etag
    return count


def status(store) -> Dict[str, Any]:
    raw = store.get_meta(META_STATUS)
    base = {"state": "not_configured", "checks_today": 0, "budget": 0, "last_run": 0.0,
            "last_error": "", "key_saved_at": 0.0, "key_last4": ""}
    if raw:
        try:
            doc = json.loads(raw)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            for k in base:
                if k in doc:
                    base[k] = doc[k]
    return base

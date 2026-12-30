"""AbuseIPDB lookups for the honeypot, run as an AWS Lambda outside the VPC.

Two entry points share one handler:
  * an S3 event on intel/config/ validates the saved key with one check;
  * the 5 minute schedule checks pending IPs within the daily budget.

The key is read from S3 and sent only in the request header. It is never
logged, returned or written anywhere else.
"""

import contextlib
import gzip
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

API = "https://api.abuseipdb.com/api/v2/check"
CONFIG_KEY = "intel/config/abuseipdb.json"
PENDING_PREFIX = "intel/pending/"
STATE_KEY = "intel/cache/state.json"
RESULTS_KEY = "intel/results/current.json.gz"
STATUS_KEY = "intel/status.json"
WELL_KNOWN_IP = "8.8.8.8"
RECHECK_AFTER = 86400
KEEP_FOR = 7 * 86400
RUN_LIMIT = 100.0
HTTP_TIMEOUT = 10

_client = None
_open = urllib.request.urlopen


def _s3():
    global _client
    if _client is None:
        import boto3

        _client = boto3.client("s3")
    return _client


def _now():
    return time.time()


def _bucket():
    return os.environ["BUCKET"]


def _budget():
    try:
        return max(1, min(1000, int(os.environ.get("DAILY_BUDGET", "900"))))
    except ValueError:
        return 900


# Fixed keys this function owns. The role has s3:ListBucket only under
# intel/pending/, so S3 answers a GET for one of these that does not exist yet
# with 403 AccessDenied instead of 404. For these keys that means "missing".
OWN_KEYS = (CONFIG_KEY, STATE_KEY, STATUS_KEY, RESULTS_KEY)


def _missing(exc, key=None):
    resp = getattr(exc, "response", None) or {}
    code = str((resp.get("Error") or {}).get("Code", ""))
    if code in ("NoSuchKey", "404", "NotFound"):
        return True
    if key not in OWN_KEYS:
        return False
    status = (resp.get("ResponseMetadata") or {}).get("HTTPStatusCode")
    return code in ("AccessDenied", "403", "Forbidden") or status == 403


def _get(key):
    try:
        return _s3().get_object(Bucket=_bucket(), Key=key)["Body"].read()
    except Exception as exc:
        if _missing(exc, key):
            return None
        raise


def _get_json(key, default):
    raw = _get(key)
    if raw is None:
        return default
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return default


def _put(key, body, content_type="application/json"):
    _s3().put_object(Bucket=_bucket(), Key=key, Body=body, ContentType=content_type,
                     ServerSideEncryption="AES256")


def _put_json(key, obj):
    _put(key, json.dumps(obj, sort_keys=True).encode("utf-8"))


def _today(now):
    return time.strftime("%Y-%m-%d", time.gmtime(now))


class Stop(Exception):
    def __init__(self, state, message, backoff=0.0):
        Exception.__init__(self, message)
        self.state = state
        self.message = message
        self.backoff = backoff


def _check(key, ip):
    """Return the result dict for one IP, or raise Stop."""
    url = API + "?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
    try:
        with _open(req, timeout=HTTP_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))["data"]
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise Stop("key_rejected", f"HTTP {exc.code}") from exc
        if exc.code == 429:
            wait = 3600.0
            with contextlib.suppress(TypeError, ValueError, AttributeError):
                wait = float(exc.headers.get("Retry-After"))
            raise Stop("rate_limited", "HTTP 429", _now() + max(1.0, wait)) from exc
        raise Stop("error", f"HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as exc:
        raise Stop("error", "request failed: " + exc.__class__.__name__) from exc
    return {
        "score": int(data.get("abuseConfidenceScore") or 0),
        "total_reports": int(data.get("totalReports") or 0),
        "distinct_users": int(data.get("numDistinctUsers") or 0),
        "last_reported": data.get("lastReportedAt") or "",
        "isp": data.get("isp") or "",
        "usage_type": data.get("usageType") or "",
        "domain": data.get("domain") or "",
        "country_code": data.get("countryCode") or "",
        "is_tor": 1 if data.get("isTor") else 0,
        "is_whitelisted": 1 if data.get("isWhitelisted") else 0,
        "checked_at": _now(),
    }


def _read_key():
    cfg = _get_json(CONFIG_KEY, None)
    if not isinstance(cfg, dict) or not isinstance(cfg.get("key"), str) or not cfg["key"].strip():
        return None, 0.0
    return cfg["key"].strip(), float(cfg.get("saved_at") or 0)


def _status(state, checks, saved_at, key, last_error="", now=None):
    out = {
        "state": state,
        "checks_today": checks,
        "budget": _budget(),
        "last_run": now if now is not None else _now(),
        "last_error": last_error,
        "key_saved_at": saved_at,
        "key_last4": key[-4:] if key else "",
    }
    _put_json(STATUS_KEY, out)
    return out


def _load_state(now):
    st = _get_json(STATE_KEY, {})
    if not isinstance(st, dict):
        st = {}
    if st.get("day") != _today(now):
        st["day"] = _today(now)
        st["checks_today"] = 0
    st.setdefault("checks_today", 0)
    st.setdefault("backoff_until", 0.0)
    results = st.get("results")
    st["results"] = results if isinstance(results, dict) else {}
    return st


def _validate():
    now = _now()
    key, saved_at = _read_key()
    st = _load_state(now)
    if key is None:
        _status("not_configured", 0, 0.0, "", now=now)
        return {"state": "not_configured"}
    try:
        _check(key, WELL_KNOWN_IP)
        state, err = "valid", ""
        st["backoff_until"] = 0.0
    except Stop as stop:
        state, err = stop.state, stop.message
        if stop.backoff:
            st["backoff_until"] = stop.backoff
    st["checks_today"] += 1
    _put_json(STATE_KEY, st)
    _status(state, st["checks_today"], saved_at, key, err, now)
    return {"state": state}


def _pending():
    """Merge pending files: (counts, consumed keys)."""
    counts, consumed = {}, []
    token = None
    while True:
        kw = {"Bucket": _bucket(), "Prefix": PENDING_PREFIX}
        if token:
            kw["ContinuationToken"] = token
        page = _s3().list_objects_v2(**kw)
        for obj in page.get("Contents") or []:
            k = obj["Key"]
            doc = _get_json(k, {})
            ips = doc.get("ips") if isinstance(doc, dict) else None
            if isinstance(ips, dict):
                for ip, n in ips.items():
                    if isinstance(ip, str) and isinstance(n, int):
                        counts[ip] = counts.get(ip, 0) + n
            consumed.append(k)
        token = page.get("NextContinuationToken") if page.get("IsTruncated") else None
        if not token:
            return counts, consumed


def _run():
    start = _now()
    key, saved_at = _read_key()
    if key is None:
        _status("not_configured", 0, 0.0, "", now=start)
        return {"state": "not_configured"}
    st = _load_state(start)
    counts, consumed = _pending()
    cutoff = start - RECHECK_AFTER
    todo = sorted(
        (ip for ip in counts
         if float((st["results"].get(ip) or {}).get("checked_at") or 0) <= cutoff),
        key=lambda ip: (-counts[ip], ip),
    )
    budget = _budget()
    state, err = "ok", ""
    if st["backoff_until"] > start:
        state, err = "rate_limited", "waiting for rate limit reset"
        todo = []
    for ip in todo:
        if st["checks_today"] >= budget:
            break
        if _now() - start >= RUN_LIMIT:
            break
        try:
            st["results"][ip] = _check(key, ip)
            st["checks_today"] += 1
        except Stop as stop:
            state, err = stop.state, stop.message
            if stop.backoff:
                st["backoff_until"] = stop.backoff
            break
    now = _now()
    st["results"] = {
        ip: r for ip, r in st["results"].items()
        if isinstance(r, dict) and now - float(r.get("checked_at") or 0) <= KEEP_FOR
    }
    _put_json(STATE_KEY, st)
    body = json.dumps({"generated_at": now, "results": st["results"]}, sort_keys=True)
    _put(RESULTS_KEY, gzip.compress(body.encode("utf-8"), mtime=0), "application/gzip")
    if state == "ok":
        prev = _get_json(STATUS_KEY, {})
        if (isinstance(prev, dict) and prev.get("state") == "key_rejected"
                and float(prev.get("key_saved_at") or 0) == saved_at):
            state, err = "key_rejected", str(prev.get("last_error") or "")
    _status(state, st["checks_today"], saved_at, key, err, now)
    for k in consumed:
        _s3().delete_object(Bucket=_bucket(), Key=k)
    return {"state": state, "checked": len(todo)}


def handler(event, context):
    try:
        records = (event or {}).get("Records") or []
        if records and any(
            str(r.get("s3", {}).get("object", {}).get("key", "")).startswith("intel/config/")
            for r in records
        ):
            return _validate()
        return _run()
    except Exception as exc:  # noqa: BLE001
        LOG.error("lookup run failed: %s", exc.__class__.__name__)
        return {"state": "error"}

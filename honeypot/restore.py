"""Reload captured history from S3 into an empty database (updates keep history).

The restore streams: it lists only the keys inside the age window (one
windowed listing per instance prefix), then reads files newest first, one at
a time, and stores each file's rows together with its "restored:<key>" mark
in one transaction (Store.import_file). It stops at max_rows per table. The
App runs it in a background thread after the listeners are up.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import re
import secrets
import sys
from typing import Any, Dict, List, Optional, Tuple

from .masking import Masker

# Default caps: the App passes min(config, these).
MAX_AGE_S = 7 * 86400
MAX_ROWS = 100000

# ".m1" marks a file written after masking existed. Any other file may hold
# clear passwords: it is masked as it is read, and scripts/clean_captures.py
# replaces it in the bucket.
KEY_RE = re.compile(
    r"^captures/[^/]+/(\d{4})/(\d{2})/(\d{2})/(requests|connections)_(\d{8}T\d{6}Z)_[0-9a-f]+(\.m1)?\.jsonl\.gz$")
MASKED_SUFFIX = ".m1.jsonl.gz"
BYTES_FIELDS = ("body_sample", "first_bytes")
DROP_FIELDS = ("id", "record_kind", "headers")
REQUIRED = {"requests": ("listener", "src_ip"), "connections": ("listener", "src_ip", "kind")}
# Bucket list() calls return at most this many keys (s3.LIST_MAX_PAGES pages
# of max_keys; LocalBucket matches). A listing that size may be cut short.
LIST_KEYS = 1000
LIST_CAP = 20 * LIST_KEYS
LIST_ROUNDS = 50


def masked_key(key: str) -> str:
    """The name of a capture file once it is masked."""
    return key if key.endswith(MASKED_SUFFIX) else key[:-len(".jsonl.gz")] + MASKED_SUFFIX


def _warn(msg: str) -> None:
    print("restore: " + msg, file=sys.stderr)


def _row_from_export(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Inverse of store.row_to_export."""
    row = {k: v for k, v in rec.items() if k not in DROP_FIELDS}
    if "headers" in rec and "headers_json" not in rec:
        row["headers_json"] = json.dumps(rec["headers"], separators=(",", ":"))
    for f in BYTES_FIELDS:
        if isinstance(row.get(f), str):
            row[f] = row[f].encode("latin-1", "replace")
    return row


def restored_id_ranges(store: Any, table: str) -> List[Tuple[int, int]]:
    """Id blocks (lo, hi] that hold restored rows (lo < id <= hi), from the
    meta "restored_ids:<table>" that Store.import_file keeps. Export skips them."""
    out: List[Tuple[int, int]] = []
    for part in str(store.get_meta("restored_ids:" + table, "") or "").split(","):
        lo, sep, hi = part.partition("-")
        if sep:
            try:
                out.append((int(lo), int(hi)))
            except ValueError:
                continue
    return out


def _instance_keys(bucket: Any, prefix: str, start_after: str) -> List[str]:
    """Keys under prefix after start_after. When a listing comes back at the
    page cap it was cut short: warn and list on from the last key."""
    keys: List[str] = []
    for _ in range(LIST_ROUNDS):
        got = bucket.list(prefix, start_after=start_after, max_keys=LIST_KEYS)
        keys.extend(got)
        if len(got) < LIST_CAP or not got:
            return keys
        _warn(f"listing {prefix} hit the page cap ({len(got)} keys); listing on after {got[-1]}")
        start_after = got[-1]
    _warn(f"listing {prefix} stopped after {LIST_ROUNDS} rounds")
    return keys


def _candidates(bucket: Any, store: Any, max_age_s: float, now: float) -> List[Tuple[str, str, str]]:
    """Eligible (sort_key, kind, key), newest first across every instance,
    not yet restored. Each instance prefix is listed from the cutoff day on."""
    cutoff = now - max_age_s
    day0 = dt.datetime.fromtimestamp(cutoff, dt.timezone.utc)
    prefixes = bucket.list_prefixes("captures/")
    if len(prefixes) >= LIST_CAP:
        _warn(f"instance listing hit the page cap ({len(prefixes)} prefixes); some may be missing")
    out = []
    for prefix in prefixes:
        # Keys are captures/<iid>/YYYY/MM/DD/<file>; this skips every older day.
        keys = _instance_keys(bucket, prefix, f"{prefix}{day0:%Y/%m/%d}")
        present = set(keys)
        for key in keys:
            m = KEY_RE.match(key)
            if not m:
                continue
            if not m.group(6) and masked_key(key) in present:
                continue  # clean_captures.py was stopped between copy and delete
            try:
                day = dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                                  tzinfo=dt.timezone.utc)
            except ValueError:
                continue
            if day.timestamp() + 86400 <= cutoff:
                continue
            if store.get_meta("restored:" + key) is not None:
                continue
            out.append((m.group(5) + key, m.group(4), key))
    out.sort(reverse=True)
    return out


def _read(bucket: Any, key: str) -> List[Dict[str, Any]]:
    got = bucket.get(key)
    if not got:
        raise FileNotFoundError("no longer in the bucket")
    try:
        text = gzip.decompress(got[0]).decode("utf-8")
    except (OSError, EOFError, ValueError):
        return []
    rows = []
    for line in text.split("\n"):  # not splitlines: rows may hold U+0085 or U+2028
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            rows.append(rec)
    return rows


def _usable(rec: Dict[str, Any], kind: str, cutoff: float) -> bool:
    ts = rec.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or ts < cutoff:
        return False
    return all(rec.get(f) is not None for f in REQUIRED[kind])


def restore_history(store: Any, bucket: Any, max_age_s: float, max_rows: int, now: float,
                    masker: Optional[Masker] = None) -> int:
    """Import recent exported rows, newest first, at most max_rows per table;
    return how many. Safe to call again: restored files are skipped, and a
    file whose import fails is not marked, so it is tried again next time."""
    if bucket is None or max_rows <= 0 or not hasattr(bucket, "list_prefixes"):
        return 0
    try:
        cands = _candidates(bucket, store, max_age_s, now)
    except Exception as exc:  # noqa: BLE001 - a listing failure must not stop the honeypot
        _warn(f"listing failed: {exc!r}")
        return 0
    masker = masker or Masker(secrets.token_bytes(32))
    cutoff = now - max_age_s
    left = {"requests": max_rows, "connections": max_rows}
    imported = 0
    for _, kind, key in cands:
        if left["requests"] <= 0 and left["connections"] <= 0:
            break
        if left[kind] <= 0:
            continue
        try:
            # Only this one file's rows are in memory at a time.
            try:
                recs = _read(bucket, key)
            except FileNotFoundError:
                if key.endswith(MASKED_SUFFIX):
                    raise
                key = masked_key(key)  # clean_captures.py replaced it since the listing
                if store.get_meta("restored:" + key) is not None:
                    continue
                recs = _read(bucket, key)
            rows = [_row_from_export(r) for r in recs if _usable(r, kind, cutoff)]
            if kind == "requests" and not key.endswith(MASKED_SUFFIX):
                rows = [masker.row(r) for r in rows]
            rows.sort(key=lambda r: float(r["ts"]))
            rows = rows[-left[kind]:]  # the newest when the cap cuts a file
            n = store.import_file(key, rows if kind == "requests" else [],
                                  rows if kind == "connections" else [], reserve=max_rows)
        except Exception as exc:  # noqa: BLE001 - leave the file unmarked; go on
            _warn(f"{key}: {exc!r}")
            continue
        left[kind] -= n
        imported += n
    return imported

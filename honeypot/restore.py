"""Reload captured history from S3 into an empty database (updates keep history)."""

from __future__ import annotations

import datetime as dt
import gzip
import json
import re
from typing import Any, Dict, List, Tuple

KEY_RE = re.compile(
    r"^captures/[^/]+/(\d{4})/(\d{2})/(\d{2})/(requests|connections)_(\d{8}T\d{6}Z)_[0-9a-f]+\.jsonl\.gz$")
BYTES_FIELDS = ("body_sample", "first_bytes")
DROP_FIELDS = ("id", "record_kind", "headers")


def _row_from_export(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Inverse of store.row_to_export."""
    row = {k: v for k, v in rec.items() if k not in DROP_FIELDS}
    if "headers" in rec and "headers_json" not in rec:
        row["headers_json"] = json.dumps(rec["headers"], separators=(",", ":"))
    for f in BYTES_FIELDS:
        if isinstance(row.get(f), str):
            row[f] = row[f].encode("latin-1", "replace")
    return row


def _candidates(bucket: Any, store: Any, max_age_s: float, now: float) -> List[Tuple[str, str, str]]:
    """Eligible (sort_key, kind, key), newest first, not yet restored."""
    cutoff = now - max_age_s
    out = []
    for key in bucket.list("captures/"):
        m = KEY_RE.match(key)
        if not m:
            continue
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
        return []
    try:
        text = gzip.decompress(got[0]).decode("utf-8")
    except (OSError, EOFError, ValueError):
        return []
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            rows.append(rec)
    return rows


def restore_history(store: Any, bucket: Any, max_age_s: float, max_rows: int, now: float) -> int:
    """Import recent exported rows; return how many. Safe to call again."""
    if bucket is None:
        return 0
    try:
        cands = _candidates(bucket, store, max_age_s, now)
    except Exception:  # noqa: BLE001 - listing failure must not stop startup
        return 0
    cutoff = now - max_age_s
    chosen: Dict[str, List[Dict[str, Any]]] = {"requests": [], "connections": []}
    for _, kind, key in cands:
        if len(chosen[kind]) < max_rows:
            rows = [r for r in _read(bucket, key) if float(r.get("ts") or 0) >= cutoff]
            chosen[kind].extend(rows)
        store.set_meta("restored:" + key, "1")
    imported = 0
    for kind, adder in (("requests", store.import_request), ("connections", store.import_connection)):
        rows = sorted(chosen[kind], key=lambda r: float(r.get("ts") or 0))
        rows = rows[-max_rows:] if max_rows > 0 else []
        top = int(store.get_meta("exported_" + kind, "0") or 0)
        for rec in rows:
            top = max(top, int(adder(_row_from_export(rec))))
            imported += 1
        if rows:
            store.set_meta("exported_" + kind, str(top))
    return imported

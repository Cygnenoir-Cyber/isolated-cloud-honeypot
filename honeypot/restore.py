"""History restore on a new instance.

Task 6 implements this. Contract of restore_history(store, bucket, max_age_s,
max_rows, now): called once at start when SQLite has no requests. Lists
captures/ (all instances) with bucket.list, reads the gzip JSON Lines files
newer than now - max_age_s, imports rows with store.import_request and
store.import_connection (at most max_rows of each, newest kept), marks each
file imported in the meta table so a restart never imports it twice, and moves
the export watermarks (meta exported_requests and exported_connections) past
the imported rows so they are never exported again. Returns the number of
rows imported. Never raises for a bad or missing file (skips it).
"""

from __future__ import annotations

from typing import Any


def restore_history(store: Any, bucket: Any, max_age_s: float, max_rows: int, now: float) -> int:
    """Import recent history from captures/. Stub: imports nothing, returns 0."""
    return 0

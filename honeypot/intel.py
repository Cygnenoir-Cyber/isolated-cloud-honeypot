"""AbuseIPDB integration, instance side. The instance never talks to
AbuseIPDB: it exchanges small files with the lookup function through its own
bucket (S3 gateway endpoint only).

Task 5 implements this. Contract:
* KEY_RE: the accepted key format (strip whitespace first).
* save_key(bucket, key_text, now): trim, validate against KEY_RE (ValueError
  otherwise, without echoing the key), then bucket.put("intel/config/abuseipdb.json",
  ...). The key is never logged or stored anywhere else.
* remove_key(bucket): bucket.delete("intel/config/abuseipdb.json").
* write_pending(store, bucket, instance_id, now): put
  intel/pending/<instance_id>/<epoch>.json listing store.ips_for_intel(...)
  with request counts; nothing when empty. Returns the key written or None.
* sync_results(store, bucket, state): GET intel/results/current.json.gz and
  intel/status.json with the ETags remembered in state (a dict this function
  owns and updates), upsert results with store.upsert_intel, keep the status
  for status(). Returns the number of results upserted.
* status(store): what the integrations page and /console/api/intel/status
  show: state (not configured, valid, key rejected, ...), checks used today,
  budget, last run, last error, key hint. Never the key.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

KEY_RE = re.compile(r"^[0-9a-f]{80}$")
CONFIG_KEY = "intel/config/abuseipdb.json"


def save_key(bucket: Any, key_text: str, now: float) -> None:
    """Validate and store the AbuseIPDB key. Stub: does nothing."""
    return None


def remove_key(bucket: Any) -> None:
    """Delete the stored key. Stub: does nothing."""
    return None


def write_pending(store: Any, bucket: Any, instance_id: str, now: float) -> Optional[str]:
    """Write the IPs waiting for a lookup; returns the key or None. Stub: None."""
    return None


def sync_results(store: Any, bucket: Any, state: Dict[str, str]) -> int:
    """Fetch lookup results and status into SQLite; returns rows upserted. Stub: 0."""
    return 0


def status(store: Any) -> Dict[str, Any]:
    """Integration state for the console. Stub: empty."""
    return {}

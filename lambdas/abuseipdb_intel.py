"""AbuseIPDB lookup function (AWS Lambda, Python 3.12, outside any VPC).

Task 5 implements this. Environment: BUCKET (the honeypot's regional
bucket), DAILY_BUDGET (checks per UTC day, at most 1000). Started every 5
minutes by EventBridge and at once by an S3 event when intel/config/ changes.
Each run: read intel/config/abuseipdb.json (missing: write status "not
configured" and stop), merge intel/pending/*, load intel/cache/state.json,
check due IPs busiest first within the budget and the time limit, handle 401
or 403 (key rejected), 429 (back off) and network errors, write
intel/results/current.json.gz (last 7 days), intel/status.json and the
cache, then delete the pending files it consumed. Never logs the key.
"""

from typing import Any, Dict


def handler(event: Any, context: Any) -> Dict[str, Any]:
    """One run. Stub: does nothing."""
    return {}

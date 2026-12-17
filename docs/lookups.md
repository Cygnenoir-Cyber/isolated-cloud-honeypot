# Map and AbuseIPDB

The console can say where a source is and how the internet rates it. Both
lookups are served by the console's internal API only. Nothing on the public
site performs a lookup, and the instance gains no route to the internet.

## Location and network (offline)

Locations and networks come from the free DB-IP Lite databases, "IP to City
Lite" and "IP to ASN Lite", in MMDB format, updated monthly. During
`deploy.py` and `update.py` your machine downloads the current month's files,
checks they parse and uploads them to your bucket under `geo/`. The instance
loads them from S3 at boot and reads them with a small built-in reader, so
lookups are local, instant and cost nothing. If you deploy with `--no-geo` the
console runs without locations and networks.

Private, reserved and the honeypot's own addresses are never looked up.
IPv4-mapped IPv6 addresses are treated as their IPv4 form.

This product includes data from DB-IP. **IP geolocation by DB-IP**
([db-ip.com](https://db-ip.com)), licensed under CC BY 4.0. The attribution
also appears in the console footer.

## AbuseIPDB reputation (optional, free)

AbuseIPDB scores an address from 0 to 100 by how often it has been reported.
The free plan allows 1,000 checks a day, and this project never goes past a
budget you control: 900 by default (`--abuseipdb-daily-budget`, at most 1000).
No money is involved at any point.

How it works:

1. In the console, open **Integrations** and paste your API key. The key is
   validated and stored in your bucket only (SSE-S3). It is never shown again,
   and never written to SQLite, logs, exports or any response.
2. Every 5 minutes the instance writes a list of new public source IPs to
   `intel/pending/`.
3. A small Lambda function outside the VPC runs on a 5-minute schedule, reads
   the key and the pending list, checks the busiest unchecked IPs against the
   AbuseIPDB API (each at most once every 24 hours) until the budget or its
   time limit, and writes `intel/results/current.json.gz` and
   `intel/status.json`.
4. The instance syncs those files every 5 minutes into SQLite; the console
   reads only SQLite.

A rejected key (401 or 403) stops the function and shows "key rejected"; a rate
limit (429) is honoured. The page shows today's checks against the budget.
Remove the key from the same page and the next run reports "not configured".

**Reporting to AbuseIPDB is not done.** This project only looks addresses up;
it never sends reports.

Lambda and EventBridge scheduled rules stay inside their always-free
allowances; see [Costs](costs.md).

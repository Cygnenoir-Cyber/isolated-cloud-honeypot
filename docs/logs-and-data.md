# Logs and data

## Where the data is

```
s3://honeypot-logs-<account>-<region>/
  AWSLogs/<account>/vpcflowlogs/<region>/YYYY/MM/DD/...   VPC flow logs
  cygne-app-logs/AWSLogs/<account>/CloudTrail/<region>/... access logs
  captures/<instance-id>/YYYY/MM/DD/*.jsonl.gz             full SQLite rows
  geo/                                                     DB-IP databases
  intel/                                                   AbuseIPDB config, results, status
  releases/, operator/                                     bundles, credentials
```

Everything under the log prefixes expires after `--retention-days` (90 by
default).

## Access logs: cygne.access/1

One record per request, gzip files at most one per minute. Every record
validates against the JSON schemas in `schemas/` (`cygne-access-1.json` for the
record, plus the file schema). A SIEM that understands the open format treats
the honeypot like any real application. Operator requests carry the tag
`operator=1`.

## Flow logs

All traffic, plain text, 600 second aggregation, no Hive or per-hour
partitions, 24 fields (see the template). Because the security group allows
only HTTPS to S3 outbound, anything else the instance tries to reach shows up
here and is a finding.

## Captures

Every 5 minutes, and on shutdown, new SQLite rows are written as gzip JSON
Lines under `captures/<instance-id>/`. Each request row holds source IP and
port, method, path, query, all headers in order, body size, SHA-256 and first
2 KiB of the body (never for `/login`), status, latency, JA3, JA4, SNI, ALPN,
TLS version and user-agent class. Non-HTTP and failed TLS connections are in a
second table.

On a new instance with an empty database, the instance restores recent history
from `captures/` and marks each file imported, so an update does not duplicate
rows. Restored rows are never exported again.

## Canaries

Fake secrets on the decoy API look like `CANARY-<id>-<LABEL>-NOT-A-SECRET`. A
later request that carries one is tagged `canary=replayed` and appears on the
console's canaries page.

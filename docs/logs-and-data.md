# Logs and data

## Where the data is

```text
s3://honeypot-logs-<account>-<region>/
  AWSLogs/<account>/vpcflowlogs/<region>/YYYY/MM/DD/...   VPC flow logs
  cygne-app-logs/AWSLogs/<account>/CloudTrail/<region>/... access logs
  captures/<instance-id>/YYYY/MM/DD/*.m1.jsonl.gz          full SQLite rows, masked
  status/, selftest/                                       self-test state
  reports/preview/                                         only with --reporting dry-run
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
second table. Rows also carry the session, the matching detection rules, the
release and, when a check failed, the reason in `held`.

## Masking

Attackers replay stolen passwords that belong to real people, so none is
stored. Before a request is written anywhere, passwords, tokens, session
values and similar fields in its path, query, headers and body are replaced
with `masked:<length>:<code>`. The code is an HMAC under a random key that
never leaves the instance: the same password gives the same code on one
instance, and nobody can turn it back. Usernames are kept, but an email address
keeps only its domain. The body hash is taken after masking. An attack sent in
place of a password, such as `${jndi:...}`, is kept from where it starts. Text
the masker cannot place is kept, so an unusual format can still slip through: treat
captures as sensitive.

Files that end in `.m1.jsonl.gz` were masked before they were written. Older
files are masked when a new instance reads them, and `deploy.py` replaces them
in the bucket after each update (`--old-captures delete` removes them instead).
A replaced file is a new object, so its retention period starts again.
`scripts/clean_captures.py` does the same on its own. Access logs under
`cygne-app-logs/` from older versions are not rewritten; they had known secret
query fields removed and expire with the retention period.

On a new instance with an empty database, the instance restores recent history
from `captures/` in the background once it is already answering requests: the
last 7 days, newest first, up to 100,000 rows per table. Each file is imported
and marked in one step, so an update never duplicates rows, and a restart picks
up where it stopped. Restored rows are never exported again. Older history stays
in the bucket.

## Canaries

The decoy hands out made-up secrets. They are random on each install and follow
no common pattern, so nobody can filter them out, and they match no real
provider's format. A later request that carries one is recognised by its value,
tagged `canary=replayed` with the page it came from, and listed on the
console's canaries page.

# Isolated cloud honeypot: design

## Goal

A single, isolated, internet-facing web host that attracts and records
pentest-like traffic (scanners, brute forcers, AI crawlers and agents that
sweep raw IP space) and emits every HTTP request as a `cygne.access/1`
application access log record, so a SIEM that understands that open format
treats it like any real application deployment. It deploys on its own, from
this repository alone, into any AWS account and region.

## Fixed requirements (from the project owner)

* One small EC2 instance, its own VPC, public IPv4, no domain. Port 80 and
  a self-signed 443. Nothing attached beyond what it strictly needs.
* A public UI plus a decoy ("ragebait") fake API. Fake secrets work
  nowhere and are never look-alikes of real provider keys.
* SQLite records every request: who (source IP and port, user agent, all
  headers), where (method, path, query, body size, bounded body sample), and
  by what (client fingerprint signals that need no outbound call).
* One real operator login, very hard to get into: a 120 character password,
  while the page advertises a 16 character maximum as bait. argon2id, constant
  time comparison, rate limiting, lockout, CSRF, strict CSP and security
  headers, strict length and charset limits, no reflection of input. Neither
  the password nor its hash is in the repository or in instance user data.
* Logs follow `cygne.access/1` exactly; tests validate every emitted record
  against the JSON schema.
* Log destination: a regional bucket the stack creates, a central bucket in
  another account, or both. Start regional only ("untracked"), switch central
  on later.
* VPC flow logs, all traffic, to the regional bucket, plain text, 600 s
  aggregation, no Hive partitions, no per-hour partitions, with the exact
  24-field custom format.
* Egress only to S3 through a gateway endpoint; any other outbound attempt is
  itself a compromise signal. Account and region are deploy-time inputs.

## Calls made here

### Language and framework: Python standard library, one dependency

The app is Python 3.9+ (the system Python of Amazon Linux 2023) on
`http.server`, `ssl` and `sqlite3`. The only third-party package is
`argon2-cffi` (with its `cffi` and `pycparser` dependencies). There is no web
framework: the surface is small, a framework adds parsing layers an attacker
can probe, and fewer packages means nothing to patch on a box that cannot
reach a package index.

S3 uploads use a small SigV4 signer written on the standard library
(credentials from IMDSv2), tested against the AWS documented signing example
and against botocore when it is installed. That removes boto3 from the
instance.

Because the instance has no route to PyPI, the deploy script downloads the
pinned argon2 wheels on the operator's machine, checks each against the
SHA-256 in `deploy/instance-wheels.lock`, and ships them inside the release
bundle. The instance unpacks them with `python3 -m zipfile`; no pip, no dnf.

### IaC: one CloudFormation template and Python scripts

`cloudformation/honeypot.yaml` holds everything: VPC, public subnet, internet
gateway, S3 gateway endpoint, security group, flow log, regional bucket and
policy, instance role, launch template, instance, and the optional central
forwarder. `scripts/deploy.py` wraps `aws cloudformation deploy`. No
Terraform, CDK or state backend to install. The scripts are Python, not
shell, so they run unchanged on Windows, macOS and Linux; they call the AWS
CLI without a shell and pass `--profile` through when given.

### Administration: immutable replacement, no SSH, no SSM

There is no SSH key, no port 22, no Session Manager (it needs interface
endpoints or internet egress, both ruled out). The instance is never changed
in place. Every change (new release, password rotation, log destination,
config) is a new launch template version, which CloudFormation answers by
replacing the instance (`LaunchTemplate.Version` is a replacement property of
`AWS::EC2::Instance`). `scripts/deploy.py --replace` forces a fresh instance
with no other change.

What the operator sees comes out through S3 and the operator console:

* `cygne-app-logs/` holds the access log records (when regional is on).
* `captures/<instance-id>/` receives a gzip JSON Lines export of the SQLite
  rows every 5 minutes and on shutdown, so captures survive replacement.
* The operator console (`/console`, HTTPS only) shows live statistics and the
  latest captures, read-only, every value HTML-escaped.

### How the password hash reaches the instance

1. `scripts/make_credential.py` runs on the operator's machine. It generates a
   random username and a 120 character password from the printable ASCII
   range, prints the password once to the terminal (or a 0600 file you name),
   and hashes it with argon2id (64 MiB, t=3, p=1).
2. The deploy script uploads `{"username": ..., "hash": ...}` to
   `s3://<regional bucket>/operator/credential-<timestamp>-<random>.json`
   with SSE-S3.
3. Only the object key travels through the stack parameters and the user
   data. The bucket policy lets nobody but the instance role read
   `operator/*`, and the instance role may read that one key only, only
   through the VPC endpoint.
4. At boot the instance fetches it to `/var/lib/honeypot/credential.json`
   (0600, owned by the service user). The app refuses to start on a hash
   that is not argon2id or is weaker than m=64 MiB, t=3.

Rotation is a new credential object and a new key parameter, which replaces
the instance.

### Central delivery: a forwarder outside the instance

The S3 gateway endpoint only reaches buckets in the instance's own region,
and the instance is meant to run in a region the central platform does not
track, so its central bucket is normally elsewhere. Opening egress to another
region's S3 would break the S3-only rule. Instead:

* The instance writes central-stamped files (records carry the central
  account and region, as the format requires) to `outbox/central/` in its own
  regional bucket.
* A small Lambda function (inline in the template, outside the VPC) is
  triggered by each new object, validates it (gzip, `{"Records": [...]}`,
  `eventSource` `access.cygne`, the central account in every record, size
  limits), writes it to the central bucket under a key built at upload time,
  with `bucket-owner-full-control`, and deletes the staged object. Lifecycle
  expires anything left in `outbox/` after 7 days.
* The forwarder role holds exactly the grant the format asks for:
  `s3:PutObject` on `<central bucket>/cygne-app-logs/AWSLogs/*` and
  `kms:GenerateDataKey` on the given key (via S3 only). Its ARN is the stack
  output `CentralWriterRoleArn`, which the central platform adds to its
  `AppLogWriterPrincipalArns`.

So the exposed instance never holds any cross-account permission. A
compromised instance can still write junk to its own outbox, which the
forwarder filters by shape.

### Keys that sort by time

The format requires keys to only ever grow. Within one minute the reader
orders keys by the 16 character random suffix. Both writers here make the
first three characters of that suffix a base-62 encoding of the millisecond
inside the minute (in ASCII order), then 13 random characters, so two files in
the same minute still sort in upload order. The suffix still matches
`[A-Za-z0-9]{16}`. The instance batcher also never writes twice in the same
UTC minute per destination, as the format asks.

## Network and isolation

* VPC with a random `10.x.y.0/24` (parameter), one public subnet, internet gateway (needed
  for inbound), IPv4 only.
* Security group: inbound TCP 80 and 443 from anywhere. Outbound: TCP 443 to
  the region's S3 managed prefix list only. Security groups are stateful, so
  replies to inbound connections still flow. Amazon DNS, IMDS and Time Sync
  are link-local services that security groups do not filter.
* S3 gateway endpoint with a policy that allows only the regional bucket, so
  even S3 egress cannot reach other buckets (including the Amazon Linux
  package repositories: there is no dnf at runtime).
* The S3 prefix list id is resolved by the deploy script and passed as a
  parameter (CloudFormation cannot look it up).
* IMDSv2 required, hop limit 1. Encrypted gp3 root volume. No key pair.
* The bootstrap disables `amazon-ssm-agent` and the dnf cache timer, so the
  host itself makes no outbound attempts; any REJECT on egress in the flow
  logs is worth a look.
* Instance role: `s3:PutObject` on `cygne-app-logs/AWSLogs/*`, `captures/*`,
  `outbox/central/*` of the regional bucket; `s3:GetObject` on the one
  release key and the one credential key. Every statement requires
  `aws:SourceVpce` to be the endpoint, so stolen role credentials are useless
  from outside the VPC.

## The app

### Listeners

* Port 80: plain HTTP.
* Port 443: TLS with a self-signed P-256 certificate generated at boot. Before
  the handshake the server peeks at the ClientHello (no data consumed) and
  computes JA3 and JA4 fingerprints, SNI, ALPN and offered TLS versions. Plain
  HTTP sent to 443 is recorded and answered with 400.
* Every connection is closed after one response (no keep-alive, no request
  smuggling surface). 10 s socket timeouts, at most 128 concurrent
  connections, request line at most 8 KiB, at most 100 headers.
* Any method is accepted and recorded; unknown ones get 405.
* Responses never echo the request: no path, query, header or body value is
  ever written back to an anonymous client. Error pages are fixed strings.

### Routes

Public UI: `/` (landing page of a fictional product, name configurable),
`/docs` (decoy API documentation), `/login` (the real operator login).

Decoy API and bait: `/api/v1/status`, `/api/v1/auth/login`,
`/api/v1/users`, `/api/v1/users/{id}`, `/api/v1/keys`, `/api/v1/admin/export`,
`/graphql`, `/openapi.json`, `/robots.txt`, `/llms.txt`, `/sitemap.xml`,
`/.well-known/security.txt`, `/.env`, `/.git/config`, `/admin` (HTTP Basic
challenge), `/config.json`; everything else is `/{unmatched}` (proxy probes
`/{proxy}`, unparsable requests `/{malformed}` with method `INVALID`). The fake secrets are random per
instance with no fixed shape. They are looked up by value, and any later
request carrying one is tagged `canary=replayed` and logged with
`auth` `forged`.

### Operator login (`/login` over HTTPS, console at `/console`)

* Over port 80 the form is shown but every submission fails without
  checking anything (credentials never travel in clear text).
* Fields: `username` `^[a-z0-9][a-z0-9_.-]{2,31}$`; `password` 1 to 120
  characters of printable ASCII (0x21 to 0x7E); `csrf` 43 base64url
  characters. Body at most 1 KiB, `application/x-www-form-urlencoded` only,
  exactly those three fields once each. Anything else is a failure with the
  same response.
* The page claims a short maximum, different on each install. The input has no `maxlength`, the server
  accepts up to 120.
* argon2id verification always runs (against the real hash) whether or not the
  username matched, and both results are combined after the fact; the
  username is compared with `hmac.compare_digest`. At most one verification
  at a time (memory bound on a 1 GiB instance); a second concurrent attempt
  gets 429 immediately.
* Rate limiting and lockout (persisted in SQLite): per source IP, 5 failures
  in 15 minutes lock the IP for 1 hour; per real username, 10 failures in 1
  hour lock the account for 1 hour (attackers who do not know the username
  cannot lock the operator out).
* CSRF: a `__Host-` cookie (its name differs on each install) with a random value and a form token that is
  its HMAC under a per-boot key, compared in constant time; `Sec-Fetch-Site`
  must be `same-origin` or `none` when present.
* Session: a second `__Host-` cookie, 32 random bytes, stored as SHA-256 only,
  bound to the source IP, 30 minute idle and 8 hour absolute expiry,
  `Secure; HttpOnly; SameSite=Strict`. Logout is a POST with CSRF.
* Login bodies are never stored in SQLite and passwords are never logged;
  only the attempted username (charset checked) and the outcome.

### Headers on every response

The order, and which of the last three optional headers appear on decoy pages,
differ on each install.

`Content-Security-Policy: default-src 'none'; style-src 'self';
img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Permissions-Policy` (all off),
`Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` `same-origin`,
`Cache-Control: no-store`. No JavaScript anywhere. No HSTS: browsers ignore
it for IP addresses.

### What SQLite stores per request

Time, listener, source IP and port, method, raw path and query (bounded),
route template, HTTP version, Host, User-Agent, every header in arrival order
with original casing (each value at most 1 KiB, 16 KiB total), declared
`Content-Length`, bytes read, SHA-256 of the masked body, the first 2 KiB of
the masked body (not for `/login`), status, response size, latency, and
fingerprints: JA3 string and hash, JA4, TLS version and cipher, SNI, ALPN,
user-agent class (`ai_crawler`, `ai_agent`, `scanner`, `script`, `automation`,
`browser`, `unknown`) and family from a local pattern list, header-order hash, whether
Host is a bare IP. Non-HTTP and failed-TLS connections are stored in a
`connections` table. The database is pruned by age and size.

### cygne.access/1 mapping

`target` and `env` are parameters (default `honeypot` and `prod`). `route` is
the template above, `path` and the redacted `query` are the raw values,
`sourceIPAddress` is the socket peer (no proxy in front), `auth` is `none`,
`failed`, `forged` or `ok`, `user` is the attempted username on login routes
when it passes a charset check, `dst` marks `auth` and `config` and
`export` routes, `client` is `{first_party: false, name: <UA family>,
kind: browser|cli}` when known, and `tags` carries `listener`, `ua_class`,
`ja3`, `ja4`, `tls`, `sni`, `host_kind`, `app_region` and `canary`.

## Deliberately left out

* IPv6, an Elastic IP, a domain, a WAF, CloudWatch agent: not needed, and
  each would be one more thing attached.
* Interface endpoints (SSM, CloudWatch Logs): they cost money and widen
  egress.

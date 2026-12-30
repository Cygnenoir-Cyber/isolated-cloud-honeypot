# Security model

## The honeypot is sealed

* Egress: the security group allows only TCP 443 to the region's S3 managed
  prefix list, and the S3 endpoint policy allows only this stack's bucket.
  Amazon DNS, the instance metadata service and Amazon Time Sync are link-local
  and not filtered by security groups.
* Lookups add no network path. Locations come from a database in S3.
  AbuseIPDB is called from a Lambda function outside the VPC, never from the
  instance.
* No SSH and no Session Manager. Every change replaces the instance.
* The app runs as an unprivileged user with `CAP_NET_BIND_SERVICE` only and a
  strict systemd sandbox.

## IAM

The instance role can write only a few prefixes and read a few exact keys of
its own bucket, always through the VPC endpoint (`aws:SourceVpce`). The bucket
policy denies reading `operator/*` and `intel/config/*` to everyone except the
role that needs them. The lookup function's role is limited to its own prefixes.

## The operator login

A random username and a 120 character password, argon2id (64 MiB, t=3), CSRF,
per-IP and per-account lockout, one hash check at a time, IP-bound sessions.
The page claims a short maximum length as bait. The password and hash are never in
the repository or in instance user data.

## Secrets

The AbuseIPDB key, operator password and session tokens are never in SQLite,
logs, exports or responses. Captured passwords and tokens are masked before they
are written (see [Logs and data](logs-and-data.md)). The AbuseIPDB key is stored only in the bucket's
`intel/config/` object and is never shown again after entry.

## What stays hidden

Nothing reachable without an operator session reveals what this is: every
console address, including assets, logos, script and API, answers like a page
that does not exist, and public responses never contain the project name.
Installs share no page and no long string that a scanner could search for:
names, texts, markup, styles, header order, error pages, certificate name and
planted secrets are generated on each one. The behaviour of the server itself
(TLS settings, one response per connection) is the same everywhere. The console uses a stricter,
separate content security policy that allows only its own script.

## Reporting a vulnerability

Open a private security advisory on the GitHub repository.

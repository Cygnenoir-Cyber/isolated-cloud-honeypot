# Isolated Cloud Honeypot

A small, self-contained web honeypot for AWS. One small EC2 instance, in
its own VPC, on a raw public IPv4 address, serves a fictional product site
and a decoy API, records every request in SQLite with client fingerprints, and
writes one `cygne.access/1` access log record per request to S3. The instance
can reach nothing but its own S3 bucket, so any other outbound attempt in the
VPC flow logs is itself a finding.

Use it to see what finds a fresh public IP (scanners, brute forcers, AI
crawlers and agents that sweep raw address space) and to check that your
detection pipeline picks up a new application under realistic hostile traffic.

## What you get

* A believable decoy site (landing, pricing, docs, status, login) and a decoy
  API with made-up secrets that are tagged when replayed.
* An operator console behind a hard login: overview, world map, request feed,
  IP profiles, canary replays, login attempts and settings.
* Offline location and network lookups (DB-IP Lite) and optional AbuseIPDB
  reputation, without giving the instance any route to the internet.
* Full SQLite capture exported to S3, so nothing is lost when the instance is
  replaced, and an updater that keeps that history.
* One CloudFormation template and Python scripts that run on Windows, macOS
  and Linux.

!!! warning
    Running a honeypot invites attacks on purpose. Use a dedicated AWS
    account or at least a dedicated region, put nothing real on it, and check
    that your provider's and your organisation's rules allow it.

## Where to go next

| I want to | Page |
| --- | --- |
| Get it running | [Quick start](quick-start.md) |
| Understand every deploy step and flag | [Deploy](deploy.md), [Configuration](configuration.md) |
| Use the console | [Operator console](console.md) |
| Know how locations and reputation work | [Map and AbuseIPDB](lookups.md) |
| Read the data | [Logs and data](logs-and-data.md) |
| Judge the risk | [Security model](security.md) |
| Move to a newer version | [Updating](updating.md) |
| Know what it costs | [Costs](costs.md) |
| See how records are checked and what reporting will share | [Checks and reporting](reporting.md) |
| Change the code | [Development](development.md) |

!!! note
    GitHub Pages needs a public repository or a paid plan. This site is built
    from the `docs/` folder by a GitHub Actions workflow on every change to
    `main`.

# Console redesign, IP lookups, updater and docs site: design

Status: approved by the owner, 2026-12-17. The repository will be public, so the
docs workflow publishes to GitHub Pages.

Reference files (approved, next to this document):

* `assets/2026-12-17-ui-mockups.html`: the four mockups. Approved: console
  option A "Night ops" layout recoloured with option B "Daylight" palette;
  decoy option A "Modern SaaS". Open it in a browser; it is self-contained.
* `assets/honeypot-logo.svg`: the honeypot logo, final.
* `assets/cygne-logo-96.png`: the Cygne Noir Cyber logo (company asset,
  provided by the company for this footer), 96 px.

## Intent

The operator console and the decoy site look unfinished. The owner (Cygne Noir
Cyber, publishing this as an open project) wants:

* a console that looks like a real security product, shows where requests
  come from on a world map and marks each requester with its AbuseIPDB
  reputation;
* a believable decoy site;
* a way to update a running honeypot to the latest source without losing
  what it captured;
* a documentation site built from the repo.

Success: an operator signs in and, at a glance, sees volume, origins,
the worst actors and what they tried, with each IP's reputation and approximate
location, and the honeypot is still as sealed as before.

## Goals

1. Console in the approved "Night ops" layout with the "Daylight" (light)
   palette, a new honeypot logo, and a "Made by Cygne Noir Cyber" footer with
   the company logo.
2. Decoy site in the approved "Modern SaaS" style.
3. Requester lookups: approximate location (offline database) and AbuseIPDB
   reputation, served by the console's internal API.
4. AbuseIPDB key added by the operator on a console Integrations page.
5. `scripts/update.py`: update to the latest source, keep captured history.
6. MkDocs site with several pages, built and published by a GitHub Actions
   workflow.

## Non-goals

* Reporting IPs to AbuseIPDB. Out of scope (owner's decision).
* Any lookup from the public decoy API or pages.
* Automatic deploys from GitHub (no cloud credentials in CI).
* In-place updates on the instance; every update is still a new instance.

## Anti-goals (a failure even if it works)

* The honeypot gains any route to the internet other than S3.
* Anything reachable without the operator session reveals that this is a
  honeypot or names Cygne Noir Cyber: console assets, the Cygne logo, the
  honeypot logo, the console script, API responses.
* Any new paid AWS service, or a cost that grows with attack volume beyond
  pennies. Everything must stay inside always-free allowances (Lambda,
  EventBridge) or the existing S3 bucket.
* The AbuseIPDB key in the repo, in user data, in logs, in SQLite exports or
  shown again after entry.
* An em or en dash in any UI text (existing repo rule, enforced by tests).

## Constraints from the existing system

* Python 3.9 standard library on the instance plus vendored, hash-pinned
  wheels (`deploy/instance-wheels.lock`). No pip, no dnf, no internet.
* Egress: TCP 443 to the S3 prefix list only, through the gateway endpoint;
  the endpoint policy allows only the stack's own bucket.
* Strict security headers on every response. Today
  `default-src 'none'; style-src 'self'; img-src 'self'; ...` with no scripts.
* Every request, including the operator's, is recorded and emitted as
  cygne.access/1; records must keep validating against the schema.
* Immutable administration: a new release or setting replaces the instance.
  SQLite on the old instance is lost; rows are exported to
  `captures/<instance>/YYYY/MM/DD/*.jsonl.gz` every 5 minutes and on stop.
* Repo tests: Python 3.9 syntax, no dashes, no account ids or keys, cfn-lint.

## Approaches considered

### Requester lookups

| Approach | Trade-off | Decision |
| --- | --- | --- |
| Lookup function in AWS outside the VPC for AbuseIPDB; location from an offline database on the instance; console internal API serves both | Honeypot stays sealed; one small free Lambda | **Chosen** |
| Open HTTPS egress from the instance and call AbuseIPDB from the app | Simplest, but a compromised box gets the internet and AWS cannot restrict 443 to one domain | Rejected by owner after discussion |
| Lookups in the operator's browser | Key in the browser, looser CSP, nothing checked while the console is closed | Rejected |
| Location via a web API (ip-api, ipwho.is) | Needs egress or the Lambda, rate limits, non-commercial terms on several | Rejected; DB-IP Lite is free with attribution and works offline |

### Updates

| Approach | Trade-off | Decision |
| --- | --- | --- |
| `scripts/update.py` on the operator machine: fetch latest source, redeploy; the new instance restores history from `captures/` | Keeps the immutable model; needs the operator to run it | **Chosen** |
| GitHub Actions deploy on release via an AWS OIDC role | Fully automatic, but gives CI a role that can change the stack; every adopter must set it up | Not now |
| Instance pulls new releases from its bucket and swaps code in place | Exposed box gets write power over its own code | Rejected |

## Design

### 1. Console (operator UI)

**Layout:** "Night ops": left rail (logo, nav, instance card), top bar (page
title, time range 1h/24h/7d/30d, search, live indicator), content, footer.
**Palette:** "Daylight": page `#f6f7fb`, cards `#ffffff` with `#e6e8ef`
borders, text `#0f172a`, muted `#64748b`, primary indigo `#4f46e5`,
risk colours high `#dc2626`, medium `#d97706`, low `#059669`. Brand accent
(logo, footer name) Cygne orange `#f36b23`. The rail may use a tinted
`#ffffff` or `#f8fafc` surface; it must read as the Night ops structure in a
light theme. System font stack only (no web fonts).

**Pages** (all under `/console`, HTTPS only, session required; without a
session they behave exactly as `/console` does today: redirect to `/login`):

| Path | Content |
| --- | --- |
| `/console` | Overview: 6 stat cards with sparklines (requests, unique IPs, countries, AbuseIPDB flagged with score 75 or more, canary replays, login attempts), world map, top countries, client mix, live request table, IP profile panel |
| `/console/feed` | Full request table, filters (client class, status, method, score band, country), paging |
| `/console/map` | Full-width map, country table |
| `/console/ips` | IPs ranked by requests, with location, ASN or ISP when known, AbuseIPDB score, first and last seen |
| `/console/ip/<ip>` | IP profile: score gauge, AbuseIPDB fields, location, requests over time, top paths, user agents, JA3/JA4, all requests |
| `/console/canaries` | Canary replays: which fake key, where, when, by whom |
| `/console/logins` | Login attempts, lockouts, usernames tried (never passwords) |
| `/console/integrations` | AbuseIPDB key form and status |
| `/console/settings` | Read-only view of the running config (target, env, destination, region, release, retention), and the time range default |

The existing logout form stays (POST `/logout`, session-bound CSRF).

**World map:** an inline SVG generated server-side. Land is drawn from a
committed, pre-simplified world outline (Natural Earth 110 m land, public
domain, converted at development time to one compact SVG path or a dot grid
and committed as a Python constant; no geodata dependency at runtime).
Equirectangular projection. Each location bucket (rounded to 1 degree) is a
circle sized by request count and coloured by its worst AbuseIPDB score band;
grey when unknown. The honeypot itself is marked at its region's coordinates
(table of AWS region to city coordinates). Arcs from sources to the honeypot
as in the mockup, limited to the top 30 locations. Hover titles via SVG
`<title>`; clicking a point filters the feed. Unknown or private locations
are counted in a "location unknown" figure, not drawn.

**Internal API** (JSON, under `/console/api/`, GET only, session required,
`Cache-Control: no-store`, 404 without a session so it never confirms its
existence to strangers):

* `summary?range=24h` stats, sparkline series, top countries, client mix
* `requests?after=<id>&limit=<n>&filters...` newest first, capped at 200
* `map?range=24h` location buckets
* `ip/<ip>` profile, including stored AbuseIPDB result and location
* `intel/status` AbuseIPDB integration state and today's usage

Input rules match the rest of the app: strict regexes for `ip`, `range`,
filter values, integer bounds; unknown parameters rejected with 400.

**Console script:** one first-party file served at `/console/assets/console.js`
(session required). It polls `requests?after=` every 5 seconds while the tab
is visible, prepends rows, updates the "updated n s ago" label, opens the IP
profile panel on row click (fetching `ip/<ip>`), and refreshes summary every
60 seconds. No framework, no external code, no `eval`, no inline handlers.
Without JavaScript every page still renders fully server-side (links instead
of the panel).

**Security headers for console responses only:**
`default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self';
img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
Decoy responses keep today's policy (no scripts at all).

**Assets** under `/console/assets/` (session required, 404 otherwise):
`console.css`, `console.js`, `cygne.png` (company logo, 96 px, from the
company's site assets), `honeypot.svg` (logo). Nothing console-specific is
placed under the public `/static/`.

**Branding:** honeypot logo from `assets/honeypot-logo.svg` (hexagon cell,
honey drop, circuit lines in Cygne orange, blue and red), company logo from
`assets/cygne-logo-96.png`; both copied into the app package as console
assets. Footer: logo, "Isolated Cloud Honeypot `<version>`", links to docs (no
"open source" wording until the repository has a licence); right side "Made by"
plus Cygne logo, "Cygne Noir Cyber", `cygnenoircyber.com`; plus the DB-IP
attribution "IP geolocation by DB-IP" linking to db-ip.com (licence
requirement).

**Operator traffic:** requests carrying a valid operator session are still
recorded (audit), tagged `operator=1` in SQLite and in the cygne record tags,
and excluded from every console statistic, the map and the feed by default.

### 2. Decoy site

"Modern SaaS" for the fictional product (`SiteName`, default "Acme Data
Exchange"): pages `/`, `/pricing`, `/docs`, `/status`, `/login`, sharing one
public stylesheet `/static/app.css`. Hero with gradient, code sample using
`YOUR_API_KEY`, invented customer names, three features, pricing with three
tiers, status page "All systems operational", footer with fictional company
links. No Cygne name or logo, no honeypot logo, no "honeypot" word anywhere
in public responses (test enforced). The login page keeps every existing rule
(16 character hint as bait, 120 character real field, CSRF, lockout) and
adopts the new look. Existing decoys (`/.env`, `/openapi.json`, ...) are
unchanged except two things: `/docs` content matches the new site, and the
canary prefix changes from `HONEYPOT-CANARY-<id>-<LABEL>-NOT-A-SECRET` to
`CANARY-<id>-<LABEL>-NOT-A-SECRET` (still obviously fake, as the original
requirement says, but without the word "honeypot"). Replay detection keys on
the id and keeps working; `canary_value`, the hygiene test, README and
`docs/design.md` are updated to match. New pages get route
templates and `dst` values like the others.

### 3. Location lookups (on the instance, offline)

* Databases: DB-IP "IP to City Lite" (location) and "IP to ASN Lite"
  (network: AS number and organisation, used for the "Network" column even
  with no AbuseIPDB key), both MMDB, CC BY 4.0, monthly. The deploy machine
  downloads the current month's files from download.db-ip.com during
  `deploy.py`/`update.py` (falling back to the previous month early in a
  month), verifies they parse, and uploads them to
  `geo/dbip-city-lite-YYYY-MM.mmdb` and `geo/dbip-asn-lite-YYYY-MM.mmdb`
  (skipped when the key exists). Their keys are new stack parameters
  `GeoCityDbKey` and `GeoAsnDbKey`; install.sh fetches them like the release.
  If absent, the honeypot runs without locations or networks.
* Reader: an MMDB reader that works with the Python 3.9 standard library
  (builder's call: a small reader written to the MaxMind DB spec, or a
  vendored pure-Python reader pinned in the wheel lock). Lookups are cached in
  memory (LRU) and stored per IP in SQLite (`ip_geo`: ip, country code, country
  name, city, lat, lon, asn, as organisation, looked up at).
* Private, reserved and the honeypot's own addresses are never looked up.

### 4. AbuseIPDB lookups (Lambda outside the VPC)

**Key entry:** `/console/integrations` has a password-type field and Save
and Remove buttons (POST, CSRF, strict format: 80 hex characters as
AbuseIPDB issues them; builder verifies the format and loosens only to a safe
charset and length if needed). Save makes the instance put
`intel/config/abuseipdb.json` (SSE-S3) in its bucket. An S3 event
notification on the `intel/config/` prefix starts the lookup function at once,
which validates the key with one check of a well-known address and writes
the outcome to `intel/status.json`. After a save the instance re-reads the
status every 15 seconds for 3 minutes (then back to every 5 minutes), so the
page shows "valid" or "key rejected" within about a minute. The form never
shows the key again. The function, not the instance, records "set on `<date>`,
ends in <last 4>" in `intel/status.json`, so it survives instance
replacement. Remove deletes the object; the next run writes "not configured".

The bucket's `NotificationConfiguration` is built with `Fn::If` so the
forwarder entry (central on) and the intel entry (`EnableAbuseIpdb`) can
coexist, each with its own prefix filter and its own `AWS::Lambda::Permission`.
The key is not stored in SQLite, logs or exports; the request body of this
route is not sampled into SQLite.

**Pending IPs:** every 5 minutes the instance writes
`intel/pending/<instance>/<epoch>.json` listing public source IPs seen since
the last write that have no result younger than 24 hours, with request counts.
Nothing is written when the list is empty.

**Lookup function** (`AbuseIpdbIntel` Lambda, Python 3.12, inline code
between markers like the forwarder, outside any VPC), run by an EventBridge
schedule every 5 minutes. Created only when a new parameter
`EnableAbuseIpdb` is `true` (default `true`; with no key saved it exits at
once). Each run:

1. Reads the key object; if missing, writes status "not configured", stops.
2. Reads and merges pending files, newest counts summed per IP.
3. Loads `intel/cache/state.json` (per IP: result and checked time; daily
   counter with UTC date; backoff until).
4. Checks IPs not checked in the last 24 hours, busiest first, with
   `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90&verbose`
   (no verbose reports list if it bloats; builder's call), stopping at a daily
   budget of 900 (parameter `AbuseIpdbDailyBudget`, max 1000) or the run's
   time limit.
5. HTTP 401 or 403: status "key rejected", stop. HTTP 429: honour
   `Retry-After` / reset headers, stop. Network errors: stop, retry next run.
6. Writes `intel/results/current.json.gz`: every result from the last 7 days
   (ip, score, total reports, distinct reporters, last reported, ISP, usage
   type, domain, country code, is Tor, is whitelisted, checked at).
7. Writes `intel/status.json`: state, checks used today, budget, last run,
   last error.
8. Deletes the pending files it consumed.

Fields stored are only those the console shows. Reports text is not kept.

**Instance sync:** every 5 minutes the instance GETs `intel/results/current.json.gz`
and `intel/status.json` with `If-None-Match`, and upserts results into SQLite
`ip_intel`. The console reads only SQLite.

**IAM (least privilege):**

* Instance role adds: `s3:PutObject` and `s3:DeleteObject` on
  `intel/config/*`, `s3:PutObject` on `intel/pending/*`, `s3:GetObject` on
  `intel/results/*` and `intel/status.json`, `s3:GetObject` on `geo/*`, all
  with the existing `aws:SourceVpce` condition.
* Lambda role: `s3:GetObject` on `intel/config/*` and `intel/pending/*`,
  `s3:ListBucket` limited to prefix `intel/pending/`, `s3:DeleteObject` on
  `intel/pending/*`, `s3:GetObject`/`PutObject` on `intel/cache/*`,
  `intel/results/*`, `intel/status.json`; logs to its own log group (retention
  14 days).
* Bucket policy: deny `GetObject` on `intel/config/*` to every principal
  except the Lambda role (same pattern as `operator/*`), deny `PutObject` on
  `intel/config/*` except the instance role.
* S3 gateway endpoint policy: today it allows only `s3:GetObject` and
  `s3:PutObject` on the bucket. Add `s3:DeleteObject` (key removal) and
  `s3:ListBucket` (history restore), still limited to the own bucket and
  `aws:PrincipalAccount`.

**Cost:** the schedule runs about 8,700 times a month, inside Lambda's
always-free 1 million requests and 400,000 GB-seconds (128 MB, a few seconds
per run). EventBridge scheduled rules are free. S3 adds a few hundred small
requests a day. Documented in the README and docs "Costs".

### 5. Updates that keep history

`scripts/update.py --stack --region [--profile] [deploy.py options]`:

1. Requires a git checkout (how the docs tell people to get the project); if
   it is not one, say so and show the clone command. Refuse with a clear
   message when there are uncommitted changes; `git fetch` and fast-forward
   the current branch (`--ref TAG` to check out a tag instead).
2. Print the old and new version (`honeypot.__version__`) and the
   `CHANGELOG.md` entries between them, falling back to `git log --oneline`.
   This work adds `CHANGELOG.md` and bumps the version to 1.1.0.
3. Refresh the geo database if a newer month is out.
4. Run `deploy.py` with the same stack, region, profile and any passed options
   (stack parameters already persist).

**History restore:** on first start, when SQLite is empty, the instance lists
`captures/` (all instances) and imports rows newer than the retention window
(at most `prune` limits) into SQLite, marking each file imported in `meta` so a
restart does not double-import. Imported rows are marked as restored and are
never exported again under the new instance's prefix (otherwise every update
would duplicate the history); the export watermark starts after them. Intel results are re-synced from S3 the same
way. Exports keep their current format; `row_to_export` must round-trip
(test). Instance role adds `s3:ListBucket` limited to prefix `captures/` and
`s3:GetObject` on `captures/*`.

### 6. Documentation site

MkDocs with the Material theme (`requirements-docs.txt`, pinned). `mkdocs.yml`
at the root, `docs_dir: docs`, `exclude_docs` for `superpowers/`. Pages:

Home, Quick start, Deploy, Configuration (all flags and parameters), Operator
console (with screenshots), Map and AbuseIPDB, Logs and data (cygne.access/1,
flow logs, captures), Security model, Updating, Costs, Development (local run,
tests), Design decisions (existing `design.md`).

Workflow `.github/workflows/docs.yml`: on push to `main` touching `docs/**`,
`mkdocs.yml` or the workflow, and on manual dispatch; `mkdocs build --strict`;
upload and deploy with the official Pages actions, pinned to commit SHAs;
`permissions: contents: read, pages: write, id-token: write`. A second job on
pull requests builds only. README links to the site. Note in the docs:
GitHub Pages needs a public repository or a paid plan.

### Tests (added to the existing suite)

* Console: every page and API route requires a session over HTTPS; 404 or
  redirect without one; strict input validation; CSP header differs only on
  console responses; no inline script or style attributes in console HTML.
* Public responses never contain "honeypot", "Cygne" or the console asset
  paths; `/console/assets/*` is 404 without a session.
* No dashes in UI text (existing test extended to new pages and the script).
* Map rendering with fixed data (snapshot of point count and colours).
* MMDB reader against a small fixture database built in the test or committed
  (with its licence noted).
* Lambda: fake HTTP and fake S3: budget, 24 hour skip, 401, 429 backoff,
  status file, results pruning, pending deletion.
* Template: new resources, IAM statements exact, bucket policy denies, cfn-lint.
* Restore: export then import round trip, no double import.
* update.py: dirty tree refusal, fast-forward path, pinned tag, delegation to
  deploy with the same arguments (fake git and fake deploy).
* MkDocs: `mkdocs build --strict` in CI.
* The repo hygiene test skips binary files (`.png`, `.webp`, `.ico`) when
  scanning text.

## Left to the builder

Exact spacing and type scale within the approved mockups; empty states;
pagination sizes; the MMDB reader choice; how the world outline is encoded;
sparkline bucket sizes; module layout (split `pages.py` into `site_pages.py`
and `console_pages.py` is suggested).

## Delivery

Built by several agents in parallel after approval, on separate files per
workstream, then integrated, tested and pushed to `main` by this session.

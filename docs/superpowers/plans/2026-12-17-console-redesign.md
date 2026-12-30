# Console redesign, IP lookups, updater and docs site: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the approved console and decoy redesign, offline location and AbuseIPDB lookups, history-keeping updates and a MkDocs site, without opening the honeypot to the internet.

**Architecture:** Task 1 (foundation) is done first, alone: it makes every edit to shared files (handler routing, `App` jobs and bucket client, store tables, template, installer, `deploy.py` wiring) and leaves stubs with fixed signatures. Tasks 2 to 7 then run in parallel, each owning a disjoint set of files and filling in its stubs. Task 8 integrates, runs everything and ships.

**Tech Stack:** Python 3.9 standard library on the instance (plus the vendored argon2 wheels), CloudFormation, AWS Lambda Python 3.12 with boto3 (runtime-provided), pytest, cfn-lint, MkDocs Material, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-17-console-redesign-design.md` (approved). Mockups and logos: `docs/superpowers/specs/assets/`.

## Global Constraints

- Instance code: Python 3.9 syntax and standard library only; no new third-party package on the instance.
- The honeypot gets no new network path: S3 through the gateway endpoint only.
- No new paid AWS service; Lambda and EventBridge only within always-free use.
- No public response (anything served without an operator session) contains `honeypot`, `Honeypot`, `cygne`, `Cygne` or `/console/assets/`.
- No em dash (U+2014) or en dash (U+2013) anywhere in the repo (`tests/test_repo_hygiene.py`).
- Console palette: page `#f6f7fb`, cards `#ffffff`, borders `#e6e8ef`, text `#0f172a`, muted `#64748b`, primary `#4f46e5`, high `#dc2626`, medium `#d97706`, low `#059669`, brand `#f36b23`. System fonts only.
- Score bands: high 75 to 100, medium 25 to 74, low 0 to 24, unknown when no result.
- AbuseIPDB key, operator password, session tokens: never in SQLite, logs, exports, S3 except `intel/config/abuseipdb.json`, or any response.
- Every cygne.access/1 record still validates against `schemas/cygne-access-1.json`.
- Agents in Tasks 2 to 7: edit only the files your task lists; do not commit; never run an AWS CLI command that needs credentials; never run trivy or Docker.
- Commits (Task 8 only): the user is the only author; no Co-Authored-By or any Claude attribution line.
- Deviation from the spec, decided here: the Lambda exists when `IntelCodeKey` is set (deploy uploads its code unless `--no-abuseipdb`) instead of a separate `EnableAbuseIpdb` parameter; the inline 4 KB limit for Lambda code is too small for it.

## Review Focus

1. Attacker-controlled strings (path `/<script>alert(1)</script>`, user agent with quotes and `</svg>`, 4 KB query, non-UTF-8 bytes) rendered in console HTML, SVG map titles and JSON: always escaped, page still renders. Test in Task 3.
2. Empty or partial data (fresh instance, no geo files, no AbuseIPDB key, IPs with no location): every console page and API route returns 200 with empty states, never 500. Test in Task 3.
3. IPv6 and IPv4-mapped sources (`2001:db8::1`, `::ffff:203.0.113.7`): geo lookup, map, IP profile route and pending list handle them; mapped addresses are treated as their IPv4 form. Tests in Tasks 3 and 4.
4. Key pasted with spaces or a trailing newline: trimmed, then validated; a rejected key never echoes back. Test in Task 5.
5. Updating twice in a row: the second restore imports nothing again and exports nothing again (no duplicate history). Test in Task 6.

---

### Task 1: Foundation (sequential, before all others)

**Files:**

- Modify: `honeypot/s3.py`, `honeypot/server.py`, `honeypot/store.py`, `honeypot/config.py`, `honeypot/handler.py`, `honeypot/pages.py`, `cloudformation/honeypot.yaml`, `deploy/install.sh`, `scripts/deploy.py`, `scripts/build_bundle.py`
- Create (stubs, owned later): `honeypot/site_pages.py` (Task 2), `honeypot/console/__init__.py`, `honeypot/console/router.py` (Task 3), `honeypot/geo.py`, `honeypot/mmdb.py` (Task 4), `honeypot/intel.py` (Task 5), `honeypot/restore.py` (Task 6), `scripts/geo_db.py` (Task 4), `scripts/build_lambda.py`, `lambdas/abuseipdb_intel.py` (Task 5)
- Test: `tests/test_foundation.py`; update `tests/test_app.py`, `tests/test_template.py`, `tests/test_deploy_scripts.py` where signatures move

**Interfaces (produced; later tasks rely on these exact names):**

- `honeypot/s3.py`: `class S3Bucket(bucket: str, region: str, credentials, timeout: float = 20.0)` with
  `put(key: str, body: bytes, content_type: str = "application/gzip") -> None`,
  `get(key: str, etag: Optional[str] = None) -> Optional[Tuple[bytes, str]]` (None on 404 and 304; returns body and ETag),
  `list(prefix: str, start_after: str = "", max_keys: int = 1000) -> List[str]` (ListObjectsV2, follows continuation, at most 20 pages),
  `delete(key: str) -> None`. `S3Writer = S3Bucket` stays as an alias. All requests SigV4-signed via the existing `sign_request`.
- `honeypot/server.py`: `class LocalBucket(root: str)` with the same four methods (files under `root`, ETag = sha256 hex of the body) and `__call__ = put` for compatibility. `App.__init__(cfg, bucket_factory: Optional[Callable[[str], Any]] = None, sink_factory=None, auth=None, store=None)`; `sink_factory` keeps working (wrapped so get/list return nothing). Attributes: `App.bucket` (the client for `cfg.regional_bucket`), `App.geo` (None or `geo.Geo`), `App.intel_fast_until: float = 0.0`.
  `App.add_job(name: str, interval_s: float, fn: Callable[[], Any]) -> None`; one daemon thread runs due jobs, logs exceptions, never dies. Registered in `start()`: `export` (cfg.export_interval), `geo` (60 s, calls `geo.enrich(self.store, self.geo)` when `self.geo`), `intel_pending` (300 s, `intel.write_pending(...)`), `intel_sync` (15 s tick; syncs when 300 s passed or `time.time() < intel_fast_until`; calls `intel.sync_results(...)`). Before listeners start: `restore.restore_history(self.store, self.bucket, cfg.max_db_age_days * 86400, cfg.max_db_rows, time.time())` when `store.request_count() == 0`.
- `honeypot/store.py`: `requests` gets column `operator INTEGER NOT NULL DEFAULT 0` (added with `ALTER TABLE` when missing) and `REQUEST_COLUMNS` includes it. New tables:
  `ip_geo(ip TEXT PRIMARY KEY, country_code TEXT, country_name TEXT, city TEXT, lat REAL, lon REAL, asn INTEGER, as_org TEXT, looked_up REAL NOT NULL)`;
  `ip_intel(ip TEXT PRIMARY KEY, score INTEGER, total_reports INTEGER, distinct_users INTEGER, last_reported TEXT, isp TEXT, usage_type TEXT, domain TEXT, country_code TEXT, is_tor INTEGER, is_whitelisted INTEGER, checked_at REAL NOT NULL)`.
  Methods: `query(sql: str, args: Tuple = ()) -> List[Dict[str, Any]]` (read-only use by the console), `request_count() -> int`, `upsert_geo(ip: str, rec: Dict[str, Any], now: float) -> None`, `ips_missing_geo(limit: int) -> List[str]`, `upsert_intel(ip: str, rec: Dict[str, Any]) -> None`, `ips_for_intel(since: float, fresh_after: float) -> List[Tuple[str, int]]` (public IPs seen since `since` with no intel newer than `fresh_after`, busiest first), `import_request(row: Dict[str, Any]) -> int`, `import_connection(row: Dict[str, Any]) -> int`.
- `honeypot/config.py`: new fields `geo_city_db: str = ""`, `geo_asn_db: str = ""`, `intel_enabled: bool = False`, `version` is not config (read `honeypot.__version__`).
- `honeypot/handler.py`:
  - `Response` gains `csp: Optional[str] = None`; `_send` sends it instead of the default CSP when set. `CONSOLE_CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"`.
  - Routing: any path equal to `/console` or starting with `/console/` resolves through `console.router.route_for(path) -> Tuple[str, Tuple[str, ...]]` and dispatches through `console.router.dispatch(handler, route: str, method: str) -> Response`. Route table, fixed here: `/console`, `/console/feed`, `/console/map`, `/console/ips`, `/console/canaries`, `/console/logins`, `/console/settings` (GET); `/console/integrations` (GET, POST); `/console/integrations/remove` (POST); `/console/ip/{ip}` (GET); `/console/api/summary`, `/console/api/requests`, `/console/api/map`, `/console/api/intel/status` (GET); `/console/api/ip/{ip}` (GET); `/console/assets/{file}` (GET); anything else `/console/{unmatched}`.
  - Public site routes `/`, `/pricing`, `/docs`, `/status`, `/login` render through `site_pages.landing(site)`, `pricing(site)`, `docs(site)`, `status(site)`, `login(site, csrf, error, notice)`; `/static/app.css` serves `site_pages.CSS`.
  - `self.ctx["operator"] = True` when `_session()` validates; `record_request` stores `operator=1` and adds tag `"operator": "1"`.
  - `_headers_list()` replaces the values of cookies `__Host-sid` and `__Host-pre` inside any `Cookie` header with `redacted`.
  - Body sample is not stored for routes `/login`, `/console/integrations`.
- Stubs (bodies raise nothing, return empty): `site_pages` (move `CSS`, `_page`, `landing`, `docs`, `login`, `simple` from `pages.py`; `pricing` and `status` as `simple` pages); `console.router` (route table above; `dispatch` serves the old console page for `/console`, 404 elsewhere); `geo.Geo(city_path: str, asn_path: str)` with `lookup(ip: str) -> Optional[Dict[str, Any]]` returning None, `geo.enrich(store, geo, limit: int = 500) -> int` returning 0; `mmdb.Reader(path: str)` with `get(ip: str) -> Optional[Dict[str, Any]]`; `intel.KEY_RE`, `save_key(bucket, key_text: str, now: float) -> None`, `remove_key(bucket) -> None`, `write_pending(store, bucket, instance_id: str, now: float) -> Optional[str]`, `sync_results(store, bucket, state: Dict[str, str]) -> int`, `status(store) -> Dict[str, Any]`; `restore.restore_history(store, bucket, max_age_s: float, max_rows: int, now: float) -> int`; `scripts/geo_db.ensure_geo_dbs(aws, bucket: str, cache_dir: str, now: datetime) -> Tuple[str, str]` returning `("", "")`; `scripts/build_lambda.build_intel_zip(out_dir: str) -> Tuple[str, str]`; `lambdas/abuseipdb_intel.handler(event, context) -> Dict[str, Any]`.
- `cloudformation/honeypot.yaml`:
  - Parameters `GeoCityDbKey`, `GeoAsnDbKey`, `IntelCodeKey` (String, default `''`, pattern `^$|^[A-Za-z0-9/_.-]{1,200}$`), `AbuseIpdbDailyBudget` (Number, default 900, min 1, max 1000). Condition `HasIntel` (IntelCodeKey not empty), `HasNotifications` (WantsCentral or HasIntel).
  - Endpoint policy: actions `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` on `<bucket>/*` plus `s3:ListBucket` on `<bucket>`, still `aws:PrincipalAccount`.
  - Instance role, each with `aws:SourceVpce`: PutObject `intel/pending/*`, `intel/config/*`; DeleteObject `intel/config/*`; GetObject `intel/results/*`, `intel/status.json`, `geo/*`, `captures/*`; ListBucket on the bucket with `s3:prefix` `captures/`.
  - `IntelLogGroup` (14 days), `IntelRole` (logs; GetObject `intel/config/*`, `intel/pending/*`; ListBucket prefix `intel/pending/`; DeleteObject `intel/pending/*`; Get and Put `intel/cache/*`, `intel/results/*`, `intel/status.json`), `IntelFunction` (python3.12, handler `abuseipdb_intel.handler`, code from `IntelCodeKey` in the bucket, 128 MB, timeout 120 s, env `BUCKET`, `DAILY_BUDGET`), `IntelSchedule` (`rate(5 minutes)`), `IntelSchedulePermission`, `IntelS3Permission`. All `Condition: HasIntel`.
  - Bucket notification: list of `!If` entries, forwarder (`outbox/central/`) and intel (`intel/config/`); bucket tags reference both permissions for ordering.
  - Bucket policy: deny GetObject `intel/config/*` unless `aws:PrincipalArn` is the intel role; deny PutObject `intel/config/*` unless it is the instance role. Lifecycle: `intel/pending/` 7 days.
  - User data exports `GEO_CITY_KEY`, `GEO_ASN_KEY`, `INTEL_ENABLED` (`true` when HasIntel).
- `deploy/install.sh`: when `GEO_CITY_KEY`/`GEO_ASN_KEY` are set, fetch to `/var/lib/honeypot/geo/` (0440 root:honeypot) and write `geo_city_db`, `geo_asn_db`, `intel_enabled` into config.json.
- `scripts/deploy.py`: `deploy(..., geo_fn=geo_db.ensure_geo_dbs, lambda_fn=build_lambda.build_intel_zip)`; after the release upload, calls `geo_fn` (unless `--no-geo`) and passes `GeoCityDbKey`/`GeoAsnDbKey`; builds and uploads `lambda/abuseipdb-intel-<sha>.zip` (unless `--no-abuseipdb`) and passes `IntelCodeKey`. New flags `--no-geo`, `--no-abuseipdb`, `--abuseipdb-daily-budget N`.
- `scripts/build_bundle.py`: CRLF normalisation also for `.js`, `.svg`, `.html`.

- [ ] **Step 1: Write failing tests** in `tests/test_foundation.py`: `test_s3bucket_get_list_delete_signed` (fake HTTPS server records method, path, query, `Authorization` present, 304 returns None); `test_localbucket_roundtrip`; `test_jobs_run_and_survive_errors` (a job raising still lets the next run happen); `test_operator_requests_tagged_and_cookie_redacted` (session request: SQLite `operator == 1`, headers_json has `__Host-sid=redacted`, cygne record tag `operator == "1"` and validates); `test_console_csp_only_on_console` (`/console` response CSP == `CONSOLE_CSP`, `/` keeps the old one); `test_console_routes_table` (each path maps to its template); `test_store_new_tables_and_migration` (old DB without `operator` column gets it).
- [ ] **Step 2: Run** `python -m pytest tests/test_foundation.py -q`. Expected: failures for missing names.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Template checks** in `tests/test_template.py`: `test_intel_resources_conditional`, `test_endpoint_policy_actions` (exactly the four actions), `test_instance_role_intel_and_restore_statements`, `test_intel_config_bucket_denies`. cfn-lint clean for us-east-1, eu-north-1, ap-south-1.
- [ ] **Step 5: Run the whole suite** `python -m pytest -q` with `CFN_LINT` set. Expected: all pass.
- [ ] **Step 6: Commit** `Foundation for console redesign, lookups and updates` (Task 8 commits later work; this one commits now so parallel agents start from it).

### Task 2: Decoy site (parallel)

**Files:** Modify `honeypot/site_pages.py`, `honeypot/pages.py` (canary prefix and `/docs` decoy text only), `README.md` and `docs/design.md` (canary prefix lines only). Test: `tests/test_site.py`; update `tests/test_repo_hygiene.py::test_fake_secrets_are_obvious_canaries`.

**Interfaces:** Consumes the `site_pages` signatures from Task 1. Produces the same signatures, plus `pages.canary_value(canary_id: str, label: str) -> str` returning `CANARY-<id>-<LABEL>-NOT-A-SECRET`.

- [ ] **Step 1: Failing tests:** `test_public_pages_render` (`/`, `/pricing`, `/docs`, `/status`, `/login` 200, link `/static/app.css`); `test_no_brand_leak_in_public_responses` (fetch every public route and decoy through a local `App`, assert none of the forbidden words from Global Constraints appear, case-insensitive for `honeypot` and `cygne`); `test_canary_prefix` (`canary_value("abc12345", "aws") == "CANARY-abc12345-AWS-NOT-A-SECRET"`); `test_login_rules_kept` (hint text says 8 to 16 characters, password input has no `maxlength`).
- [ ] **Step 2: Run** `python -m pytest tests/test_site.py -q`; expected FAIL.
- [ ] **Step 3: Implement** "Modern SaaS" from the mockup (`assets/2026-12-17-ui-mockups.html`, option A of section 2): nav Product, Pricing, Docs, Status, Sign in, Get an API key; hero with badge, gradient headline, code card using `YOUR_API_KEY`; invented customer names; three features; pricing with three tiers (Free, Team, Enterprise); status page "All systems operational" with a few components; footer with fictional company links. One public stylesheet `site_pages.CSS` (bytes). No scripts, no inline style attributes.
- [ ] **Step 4: Run** `python -m pytest -q`; expected PASS.

### Task 3: Console UI and internal API (parallel)

**Files:** Create `honeypot/console/pages.py`, `honeypot/console/api.py`, `honeypot/console/queries.py`, `honeypot/console/worldmap.py`, `honeypot/console/regions.py`, `honeypot/console/assets/console.css`, `console.js`, `honeypot.svg` (copy of `docs/superpowers/specs/assets/honeypot-logo.svg`), `cygne.png` (copy of `assets/cygne-logo-96.png`); modify `honeypot/console/router.py`; remove `console()` and console helpers from `honeypot/pages.py` only after `router.dispatch` no longer uses them. Test: `tests/test_console.py`.

**Interfaces:**

- Consumes: Task 1 route table, `Store.query`, `ip_geo`, `ip_intel`, `App.geo`, `intel.save_key`, `intel.remove_key`, `intel.status`, `App.intel_fast_until`, `CONSOLE_CSP`, `handler._session()`, `handler._console_csrf(th)`.
- Produces: `queries.summary(store, since: float, until: float) -> Dict[str, Any]` (keys `requests`, `unique_ips`, `countries`, `flagged`, `canary_replays`, `login_attempts`, `logins_locked`, `series` with 12 buckets per metric, `top_countries` list of `(code, name, count)`, `client_mix` list of `(class, count)`), `queries.requests(store, after_id: int, limit: int, filters: Dict[str, str]) -> List[Dict[str, Any]]`, `queries.map_points(store, since: float) -> List[Dict[str, Any]]` (`lat`, `lon` rounded to 1 degree, `count`, `worst_score`, `label`), `queries.ip_profile(store, ip: str) -> Dict[str, Any]`; `worldmap.render(points, honeypot_region: str) -> str` (SVG text); `regions.COORDS: Dict[str, Tuple[float, float]]` for every commercial AWS region.

Rules: every query excludes `operator = 1`; range values `1h`, `24h`, `7d`, `30d` only; IP path segment must parse with `ipaddress.ip_address` (IPv4-mapped normalised to IPv4); filters: `class` in the known ua classes, `status` 3 digits, `method` `^[A-Z]{3,7}$`, `band` in `high,medium,low,unknown`, `country` `^[A-Z]{2}$`; any other parameter: 400. Without a session: pages redirect 303 to `/login`, API and assets return 404. Integrations POST: form `csrf` and `key` (Save) or `csrf` (Remove), body at most 512 bytes; on save sets `app.intel_fast_until = now + 180`. Each map point is a link to `/console/feed?country=<code>` and carries an SVG `<title>` with place, count and worst score. Land outline: Natural Earth 110 m land (public domain), simplified at development time into a constant in `worldmap.py` (a dot grid like the mockup is acceptable); record the source and licence in a comment. Footer: honeypot logo, `Isolated Cloud Honeypot <version>`, docs link; "Made by", Cygne logo, "Cygne Noir Cyber", `cygnenoircyber.com`; "IP geolocation by DB-IP" linked to `https://db-ip.com`.

- [ ] **Step 1: Failing tests:** `test_pages_need_session` (each page 303 to `/login` without session; API and assets 404); `test_pages_render_with_session` (each page 200, CSP equals `CONSOLE_CSP`, contains footer texts, no `style=` or `on*=` attributes, no `<script>` without `src`); `test_attacker_strings_escaped` (Review Focus 1: request with the listed hostile path and user agent appears escaped in `/console`, `/console/feed`, map SVG titles and `/console/api/requests` JSON); `test_empty_store_everywhere_200` (Review Focus 2); `test_ipv6_and_mapped` (`/console/ip/2001:db8::1` 200; `::ffff:203.0.113.7` resolves to the IPv4 profile); `test_bad_params_400` (`range=2d`, unknown parameter, `band=red`); `test_operator_rows_excluded`; `test_integrations_save_and_remove` (fake bucket receives `intel/config/abuseipdb.json`; page shows status, never the key; bad CSRF 403); `test_map_points_and_colours` (fixed data: point count, high score point uses `#dc2626`); `test_assets_served_with_session` (css, js, svg, png with correct content types).
- [ ] **Step 2: Run** `python -m pytest tests/test_console.py -q`; expected FAIL.
- [ ] **Step 3: Implement** the pages from the spec's table in the Night ops layout with the Daylight palette (see mockup section 1 option A for structure, option B for colours). Server-side rendering of every page; `console.js` adds polling of `/console/api/requests?after=` every 5 s while visible, the IP side panel via `/console/api/ip/<ip>`, summary refresh every 60 s, and nothing else. Use `textContent` and DOM building only (no `innerHTML` with data).
- [ ] **Step 4: Run** `python -m pytest -q`; expected PASS.

### Task 4: Offline location lookups (parallel)

**Files:** `honeypot/mmdb.py`, `honeypot/geo.py`, `scripts/geo_db.py`. Test: `tests/test_geo.py`, helper `tests/mmdb_writer.py` (minimal MMDB writer used only to build fixtures).

**Interfaces:** Consumes `Store.ips_missing_geo`, `Store.upsert_geo`. Produces the Task 1 signatures. `Geo.lookup` returns keys `country_code`, `country_name`, `city`, `lat`, `lon`, `asn`, `as_org` (any may be None); never looks up private, loopback, link-local, multicast, reserved or unspecified addresses; IPv4-mapped IPv6 is looked up as IPv4; LRU cache of 4096 entries. `mmdb.Reader` implements the MaxMind DB format (metadata marker, search tree with 24/28/32-bit records, IPv4 in an IPv6 tree at `::/96`, data section types map, utf8 string, double, uint16/32/64/128, int32, array, boolean, pointer). `geo_db.ensure_geo_dbs` downloads `https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.mmdb.gz` and `.../dbip-asn-lite-YYYY-MM.mmdb.gz`, falls back to the previous month on HTTP 404, caches in `cache_dir`, checks each opens with `mmdb.Reader` and answers a lookup for `1.1.1.1`, uploads to `geo/<name>.mmdb` unless `aws.ok("s3api", "head-object", ...)` finds it, returns both keys.

- [ ] **Step 1: Failing tests:** `test_reader_ipv4_ipv6_and_mapped` (fixture with `203.0.113.0/24` and `2001:db8::/32`); `test_reader_record_sizes_24_28_32`; `test_geo_skips_private_and_caches`; `test_enrich_fills_ip_geo`; `test_geo_db_month_fallback_and_skip_existing` (fake urlopen and fake `Aws`); `test_real_dbip_file_if_present` (skipped unless env `DBIP_CITY_MMDB` points to a file).
- [ ] **Step 2: Run** `python -m pytest tests/test_geo.py -q`; FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python -m pytest -q`; PASS.

### Task 5: AbuseIPDB lookups (parallel)

**Files:** `lambdas/abuseipdb_intel.py`, `honeypot/intel.py`, `scripts/build_lambda.py`. Test: `tests/test_intel.py`, `tests/test_intel_lambda.py`.

**Interfaces:** Consumes `Store.ips_for_intel`, `Store.upsert_intel`, `App.bucket` methods. Produces Task 1 signatures. Object formats (fixed):

- `intel/config/abuseipdb.json`: `{"key": str, "saved_at": float}`.
- `intel/pending/<instance>/<epoch>.json`: `{"ips": {"<ip>": count}}`.
- `intel/cache/state.json`: `{"day": "YYYY-MM-DD", "checks_today": int, "backoff_until": float, "results": {"<ip>": {result}}}`.
- `intel/results/current.json.gz`: `{"generated_at": float, "results": {"<ip>": {result}}}` for results checked in the last 7 days; result keys `score, total_reports, distinct_users, last_reported, isp, usage_type, domain, country_code, is_tor, is_whitelisted, checked_at`.
- `intel/status.json`: `{"state": "not_configured" | "valid" | "ok" | "key_rejected" | "rate_limited" | "error", "checks_today": int, "budget": int, "last_run": float, "last_error": str, "key_saved_at": float, "key_last4": str}`.

`KEY_RE = re.compile(r"^[A-Za-z0-9]{40,128}$")`, applied after `strip()`. `write_pending` lists `store.ips_for_intel(since=now-86400, fresh_after=now-86400)`, writes only when non-empty, at most 2000 IPs. `sync_results` uses the ETags kept in `state` and returns the number upserted. Lambda: on an S3 event for `intel/config/` it checks `8.8.8.8` once to validate and writes status `valid` or `key_rejected`; on schedule it does the run described in the spec (budget from `DAILY_BUDGET`, 24 hour skip, busiest first, 401/403 stop with `key_rejected`, 429 honours `Retry-After` into `backoff_until`, stops at 100 s elapsed), deletes consumed pending files, never logs the key. `build_intel_zip` writes a reproducible zip (fixed timestamps, sorted) containing `abuseipdb_intel.py`, returns path and sha256.

- [ ] **Step 1: Failing tests:** `test_key_trim_and_validate` (Review Focus 4); `test_save_and_remove_key_objects`; `test_write_pending_only_when_needed`; `test_sync_results_uses_etag`; lambda with fake boto3 and fake urlopen: `test_lambda_not_configured`, `test_lambda_budget_and_skip`, `test_lambda_401_marks_rejected`, `test_lambda_429_backoff`, `test_lambda_s3_event_validates_key`, `test_lambda_prunes_results_older_than_7_days`, `test_lambda_never_logs_key` (capture logging); `test_build_intel_zip_reproducible`.
- [ ] **Step 2: Run** `python -m pytest tests/test_intel.py tests/test_intel_lambda.py -q`; FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python -m pytest -q`; PASS.

### Task 6: Updates that keep history (parallel)

**Files:** `honeypot/restore.py`, `scripts/update.py`, `CHANGELOG.md`, `honeypot/__init__.py` (version `1.1.0`). Test: `tests/test_restore.py`, `tests/test_update.py`.

**Interfaces:** Consumes `Store.import_request`, `Store.import_connection`, `Store.set_meta`, bucket `list`/`get`, `deploy.main`. Produces `restore.restore_history(...)` as in Task 1: lists `captures/`, skips keys whose date path is older than `max_age_s`, imports at most `max_rows` rows newest first, records each imported key in meta `restored:<key>`, then sets `exported_requests`/`exported_connections` to the max ids so imported rows are never exported again. `update.py`: `main(argv) -> int`; flags `--stack`, `--region`, `--profile`, `--ref TAG`, `--yes`, and every `deploy.py` flag passed through unchanged. Uses `git status --porcelain` (refuse when not empty), `git fetch`, `git merge --ff-only @{u}` or `git checkout TAG`, prints `honeypot.__version__` before and after and the `CHANGELOG.md` sections in between (else `git log --oneline OLD..NEW`), then runs `deploy.main([...])`. When not a git checkout: prints the clone command `git clone https://github.com/Cygnenoir-Cyber/isolated-cloud-honeypot.git` and exits 1.

- [ ] **Step 1: Failing tests:** `test_export_then_restore_roundtrip` (exported rows import back equal, bytes sample preserved); `test_restore_twice_imports_nothing_and_exports_nothing` (Review Focus 5); `test_restore_respects_age_and_rows`; `test_update_refuses_dirty_tree`; `test_update_fast_forward_then_deploy_same_args` (fake git runner, fake deploy); `test_update_ref_checks_out_tag`; `test_update_not_a_checkout`.
- [ ] **Step 2: Run** `python -m pytest tests/test_restore.py tests/test_update.py -q`; FAIL.
- [ ] **Step 3: Implement.** `CHANGELOG.md` starts with `## 1.1.0` listing this work and `## 1.0.0` for the first release.
- [ ] **Step 4: Run** `python -m pytest -q`; PASS.

### Task 7: Documentation site (parallel)

**Files:** `mkdocs.yml`, `requirements-docs.txt`, `.github/workflows/docs.yml`, `docs/index.md`, `docs/quick-start.md`, `docs/deploy.md`, `docs/configuration.md`, `docs/console.md`, `docs/lookups.md`, `docs/logs-and-data.md`, `docs/security.md`, `docs/updating.md`, `docs/costs.md`, `docs/development.md`; `README.md` (add docs link and `update.py` command only). Test: `tests/test_docs.py`.

**Interfaces:** Consumes flag names from Tasks 1, 4, 5, 6 as listed in this plan. Produces nothing code depends on.

`mkdocs.yml`: `site_name: Isolated Cloud Honeypot`, `docs_dir: docs`, theme `material` with light and dark palettes using primary indigo, `exclude_docs: superpowers/`, nav in the spec's order with `design.md` as "Design decisions". Workflow: triggers `push` to `main` on `docs/**`, `mkdocs.yml`, `requirements-docs.txt`, the workflow file; `pull_request` (build only); `workflow_dispatch`; `permissions: contents: read`; deploy job adds `pages: write`, `id-token: write`, environment `github-pages`; steps `actions/checkout`, `actions/setup-python` (3.12), `pip install -r requirements-docs.txt`, `mkdocs build --strict`, `actions/upload-pages-artifact`, `actions/deploy-pages`, each pinned to a full commit SHA with the version in a comment. Commands in docs use PowerShell blocks, matching README.

- [ ] **Step 1: Failing tests:** `test_mkdocs_nav_files_exist` (every nav entry exists); `test_workflow_actions_pinned_by_sha` (every `uses:` has a 40 hex SHA); `test_docs_mention_costs_and_attribution` (`costs.md` mentions the always-free Lambda allowance; `lookups.md` contains "IP geolocation by DB-IP").
- [ ] **Step 2: Run** `python -m pytest tests/test_docs.py -q`; FAIL.
- [ ] **Step 3: Write the pages and config.** Install `requirements-docs.txt` in the scratchpad venv and run `mkdocs build --strict -d <scratchpad>/site`; expected no warnings.
- [ ] **Step 4: Run** `python -m pytest -q`; PASS.

### Task 8: Integrate, verify, ship (sequential, after 2 to 7)

- [ ] **Step 1:** `python -m pytest -q` with `CFN_LINT` set; all pass. `mkdocs build --strict`; clean.
- [ ] **Step 2:** `python scripts/run_local.py --reset`; sign in; check every console page in the browser at 1440 px against the mockup; check `/`, `/pricing`, `/status`, `/login`; screenshot the overview for `docs/console.md`.
- [ ] **Step 3:** Build the bundle twice; same sha256. Build the lambda zip twice; same sha256.
- [ ] **Step 4:** Fresh reviewer over the whole diff against the spec.
- [ ] **Step 5:** Commit per task in small logical commits (user as only author, no attribution line), push to `main`.

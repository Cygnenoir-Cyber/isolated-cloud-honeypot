# Changelog

## Unreleased

- MIT license, code of conduct, contributing guide, accessibility statement, issue and pull request templates.
- Codacy security scan workflow that uploads results to GitHub code scanning.
- Captured passwords, tokens and session values are masked before they are stored. Updating masks the capture files already in the bucket; `--old-captures delete` removes them instead.
- Every install now makes up its own site: name, texts, markup, styles, error pages, headers, cookies, certificate name, planted secrets and private address range. Without a session, console addresses answer like any missing page.
- `--reporting off|dry-run`. Off is the default and creates nothing. Later versions will require reporting; `on` is refused for now.
- Detection rules with IDs, versions and ATT&CK, CWE and CVE numbers, shown on the console.
- Every record is checked; records that fail are held with the reason. An hourly self-test sends harmless attacks from outside and marks data unverified when it fails twice.
- New stacks use `t4g.micro` by default; existing stacks keep their type. The cost page now has real prices.
- Browser automation (headless Chrome, Playwright, Selenium) has its own client class and is no longer counted as an AI agent.
- The generated operator password is printed only to an interactive terminal; redirected output needs --password-file.

## 1.1.0

- New operator console: dashboard, live feed, map, IPs, canaries, logins, integrations and settings, with a light palette and a content security policy that allows only its own scripts and styles.
- New decoy site: landing, pricing, docs, status and sign-in pages that give nothing away.
- Offline location lookups for every source address (country, city, ASN) from a MaxMind-format database fetched at deploy time.
- AbuseIPDB lookups through an optional free-tier Lambda that reads pending addresses from the bucket; the honeypot itself gets no new network path.
- scripts/update.py: updates a deployed honeypot to the latest source, shows the changes and redeploys.
- History restore: a new instance reloads recent captured rows from the bucket, so updates keep history and never export it twice.
- Documentation site built with MkDocs.
- Deploy scripts are now Python and run on Windows, macOS and Linux; deploy and destroy accept --profile.
- Session cookies are redacted in stored request headers; operator requests are tagged and kept out of the attacker statistics.
- Canary token prefix changed.

## 1.0.0

- First release: isolated honeypot web app on a single instance with no route to the internet, request and connection capture, cygne.access/1 logs, CloudFormation stack and deploy scripts.

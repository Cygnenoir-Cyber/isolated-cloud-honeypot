# Development

## Run it locally

No AWS needed. Requires the `openssl` CLI.

```powershell
pip install -r requirements-dev.txt
python scripts/run_local.py --reset
```

It listens on `http://127.0.0.1:8080` and `https://127.0.0.1:8443`, writes the
would-be S3 objects under `local-run/out/`, keeps SQLite in
`local-run/captures.db`, and puts a throwaway operator password in
`local-run/operator-password.txt`.

## Tests

```powershell
python -m pytest
```

The suite covers the access log schema, S3 signing, TLS fingerprinting, login
and lockout, an end-to-end run on real listeners, console escaping and
sessions, the deploy and update scripts against fakes, the template's security
properties with `cfn-lint`, the lookup function, Python 3.9 syntax and
repository hygiene (no dashes, account ids or keys).

## Rules for instance code

Anything under `honeypot/` is Python 3.9 syntax and standard library only
(plus the vendored argon2 wheels). The instance has no pip and no internet.

## Build these docs

```powershell
pip install -r requirements-docs.txt
mkdocs serve
```

`mkdocs build --strict` is what CI runs; it fails on any broken link.

## Layout

```text
honeypot/      the app
cloudformation/honeypot.yaml   the whole stack
deploy/        installer and systemd unit run on the instance
scripts/       deploy, update, destroy, build, local run
schemas/       cygne.access/1 JSON schemas
tests/         pytest suite
docs/          this site
```

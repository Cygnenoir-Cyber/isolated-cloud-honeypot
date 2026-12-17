# Updating

Updates keep the immutable model: a new release means a new instance. The
updater keeps what the old one captured.

```powershell
python scripts/update.py --stack honeypot --region eu-north-1 --profile my-profile
```

What it does:

1. Needs a git checkout (clone the repository as in the quick start). It
   refuses to run with uncommitted changes, then fetches and fast-forwards the
   current branch.
2. Shows the old and new version and the `CHANGELOG.md` entries between them,
   falling back to `git log --oneline`.
3. Refreshes the DB-IP databases if a newer month is out.
4. Runs `deploy.py` with the same stack, region, profile and any other options
   you pass. Stack parameters already persist.

## Pin a release

```powershell
python scripts/update.py --stack honeypot --region eu-north-1 --profile my-profile --ref v1.1.0
```

`--ref TAG` checks out that tag instead of the branch tip.

## History

The new instance, finding an empty database, lists `captures/` and imports rows
inside the retention window, marking each file imported. Updating twice in a row
imports nothing again and never duplicates history. Reputation results are
synced again from S3.

Your operator password stays the same unless you add `--rotate-password`. The
public IP changes, because the instance is replaced.

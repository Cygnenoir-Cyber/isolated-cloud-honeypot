# Quick start

## What you need

* AWS CLI v2 on `PATH` with credentials for the target account.
* Python 3.9 or newer with `argon2-cffi` and pip.
* Git, to clone the repository (updates use it).

## Steps

Get the code:

```powershell
git clone https://github.com/Cygnenoir-Cyber/isolated-cloud-honeypot.git
```

Install the one Python dependency the deploy script needs:

```powershell
pip install argon2-cffi
```

Deploy (replace the region and profile with yours):

```powershell
python scripts/deploy.py --stack honeypot --region eu-north-1 --profile my-profile
```

The script prints the account it is about to use, creates the stack, and
prints a generated operator username and password **once**. Put them in a
password manager, or pass `--password-file PATH` to write them to a file only
you can read. The password is printed only in an interactive terminal; if the
output is redirected or logged, the script stops and asks for `--password-file`.

After 3 to 5 minutes, open the `OperatorConsoleUrl` stack output
(`https://<public ip>/login`), accept the self-signed certificate and sign in.

## Optional: reputation lookups

The console shows a location for every source out of the box. To add
AbuseIPDB reputation, open **Integrations** in the console and save a free API
key. See [Map and AbuseIPDB](lookups.md).

## Updating later

```powershell
python scripts/update.py --stack honeypot --region eu-north-1 --profile my-profile
```

See [Updating](updating.md).

## Removing it

```powershell
python scripts/destroy.py --stack honeypot --region eu-north-1 --profile my-profile
```

This removes everything except the log bucket.

# Isolated cloud honeypot

A small, self-contained web honeypot for AWS. One small EC2 instance, in
its own VPC, on a raw public IPv4 address (port 80 and a self-signed 443),
that serves a fictional product site and a decoy API, records every request
in SQLite with client fingerprints, and writes one
[`cygne.access/1`](schemas/cygne-access-1.json) access log record per request
to S3. VPC flow logs of all traffic go to the same bucket. The instance can
reach nothing but its own S3 bucket, so any other outbound attempt in the
flow logs is itself a finding.

Use it to see what finds a fresh public IP (scanners, brute forcers, AI
crawlers and agents that sweep raw address space) and to check that your
detection pipeline picks up a new application under realistic hostile
traffic.

Everything deploys from this repository with your own AWS credentials. There
is no SSH, no Session Manager and no dependency on any other platform.

> Running a honeypot invites attacks on purpose. Use a dedicated AWS account
> of its own, put nothing real on it, and check that your provider's and your
> organisation's rules allow it.
>
> **Reporting is off.** This version shares nothing with anyone. Later
> versions will require reporting to a shared intelligence platform, which
> does not accept reports yet. `--reporting dry-run` shows what would be
> sent. See [Checks and reporting](docs/reporting.md).

## What you get

| Piece | What it does |
| --- | --- |
| Public UI | Landing page and API docs of a fictional product, plus `/login`. Name, texts, layout, colours, error pages and certificate are made up on each install, so installs do not look alike. |
| Decoy API | `/api/v1/*`, `/graphql`, `/openapi.json`, `/llms.txt`, `/robots.txt`, `/.env`, `/.git/config`, `/config.json`, `/admin` (Basic auth). It hands out made-up secrets that work nowhere and follow no real provider's format; a later request that carries one is tagged `canary=replayed`. |
| Operator login | `/login` over HTTPS. A random username and a 120 character password, argon2id (64 MiB, t=3), CSRF, per-IP and per-account lockout, one hash check at a time, IP-bound sessions. The page claims a short maximum length as bait. |
| Operator console | `/console` (HTTPS, signed in): request counts, top IPs, attack attempts with CVE and ATT&CK numbers, client classes, JA4 fingerprints, checks and held records. Everything HTML-escaped. |
| SQLite capture | Every request: source IP and port, method, path, query, all headers in order, body size, SHA-256 and the first 2 KiB of the body (never for `/login`), with passwords, tokens and session values masked before anything is written, status, latency, JA3, JA4, SNI, ALPN, TLS version, user-agent class. Non-HTTP and failed TLS connections in a second table. |
| Access logs | `cygne.access/1` gzip files under `cygne-app-logs/AWSLogs/<account>/CloudTrail/<region>/...`, one per minute at most. |
| Capture export | Every 5 minutes, new SQLite rows as gzip JSON Lines under `captures/<instance-id>/`, so nothing is lost when the instance is replaced. |
| Flow logs | All traffic, plain text, 600 s aggregation, no Hive or per-hour partitions, 24 fields (see the template). |

Documentation site: <https://cygnenoir-cyber.github.io/isolated-cloud-honeypot/>.
Design and reasoning: [docs/design.md](docs/design.md).

## Repository layout

```text
honeypot/                 the app (Python 3.9+, standard library + argon2-cffi)
cloudformation/           honeypot.yaml: the whole stack, one template
deploy/                   install.sh and the systemd unit run on the instance,
                          instance-wheels.lock (pinned argon2 wheels)
scripts/                  deploy.py, destroy.py, build_bundle.py,
                          make_credential.py, run_local.py
schemas/                  cygne.access/1 JSON schemas (record and file)
tests/                    pytest suite
docs/design.md            design decisions
```

## Requirements

On the machine you deploy from:

* AWS CLI v2 on `PATH`, with credentials for the target account (admin or
  equivalent: the stack creates a VPC, IAM roles, an S3 bucket, an instance
  and optionally a Lambda function). Version 1 does not work (it has no
  `aws sso login`); the scripts check `aws --version` and stop on v1.
* Python 3.9 or newer with `argon2-cffi` (`pip install argon2-cffi`) and pip.
  The deploy script downloads the instance's wheels from PyPI and checks
  their SHA-256 against `deploy/instance-wheels.lock`.

No shell is needed: the scripts are Python and run the same in PowerShell,
cmd, bash or zsh. On Windows use `python` (or `py`); on macOS and Linux
`python3` if `python` is not Python 3.

### AWS credentials and profiles

Every script takes `--profile NAME` and passes it to each AWS CLI call. Any
profile in `~/.aws/config` (`%USERPROFILE%\.aws\config` on Windows) works:

* Access keys: nothing extra to do.
* Assume-role profiles (`role_arn` with `source_profile`), with or without
  `mfa_serial`: the first AWS call asks for the MFA code on the terminal and
  the CLI caches the role credentials, so you are asked once per session.
* IAM Identity Center (SSO) profiles (`sso_session` or `sso_start_url`): sign
  in first with `aws sso login --profile NAME`. Only these need it.

Without `--profile` the CLI uses the `AWS_PROFILE` environment variable, then
the default profile. `aws sts get-caller-identity --profile NAME` shows which
account a profile reaches. The deploy script prints the account it is about
to use before changing anything.

## Deploy

```powershell
python scripts/deploy.py --stack honeypot --region eu-north-1 --profile my-profile
```

Leave out `--profile` to use `AWS_PROFILE` or the default profile. Run
`python scripts/deploy.py --help` for every option.

What happens:

1. The stack is created without an instance: VPC, subnet, internet gateway,
   S3 gateway endpoint, security group, flow log, bucket
   `honeypot-logs-<account>-<region>`, instance role.
2. A credential is generated on your machine. The username and password are
   printed **once**; put them in a password manager. Use
   `--password-file PATH` to write them to a 0600 file instead (required
   when the output is not an interactive terminal). Only the
   username and the argon2id hash are uploaded, to
   `operator/credential-<time>-<random>.json`, which nobody but the instance
   role may read.
3. The release bundle (app, installer, wheels) is built reproducibly and
   uploaded to `releases/<sha256>.tar.gz`.
4. The stack is updated with the release key, its SHA-256 and the credential
   key. The instance boots, fetches both through the S3 endpoint, checks the
   bundle hash, installs and starts.

After 3 to 5 minutes, open the `OperatorConsoleUrl` output
(`https://<public ip>/login`), accept the self-signed certificate and sign
in.

### Parameters

`deploy.py` flags map to template parameters. Omitted flags keep the stack's
current value (or the default on the first run).

| Flag | Parameter | Default | Meaning |
| --- | --- | --- | --- |
| `--stack` | (stack name) | required | CloudFormation stack name. |
| `--region` | (stack region) | required | Where to run. Pick a region nothing else of yours uses. |
| `--profile` | (AWS CLI) | `AWS_PROFILE`, then default | AWS CLI profile to deploy with. |
| `--log-destination` | `LogDestination` | `regional` | `regional`, `central` or `both`. |
| `--central-bucket` | `CentralBucketName` | | Central CloudTrail bucket in another account. |
| `--central-region` | `CentralBucketRegion` | | Region of that bucket and its trail. |
| `--central-account` | `CentralAccountId` | | 12-digit account of that trail. |
| `--central-kms-key` | `CentralKmsKeyArn` | | The bucket's default KMS key, if it uses SSE-KMS. |
| `--instance-type` | `InstanceType` | `t4g.micro` | `t2.micro`, `t3.micro`, `t3.small`, `t4g.micro`, `t4g.small` (t4g switches to the arm64 AMI). |
| `--site-name` | `SiteName` | made up | Fictional product name on the UI. |
| `--target` | `AppTarget` | `honeypot` | `target` of every access log record. |
| `--env` | `AppEnv` | `prod` | `env` of every access log record. |
| `--bucket-prefix` | `BucketNamePrefix` | `honeypot-logs` | Bucket name is `<prefix>-<account>-<region>`. |
| `--retention-days` | `LogRetentionDays` | `90` | Expiry for flow logs, access logs and captures. |
| `--log-readers` | `LogReaderPrincipalArns` | | Principals (for example a SIEM's reader role) allowed to read the regional logs. |
| `--reporting` | `Reporting` | `off` | `off` or `dry-run`. `on` is not available yet. See [Checks and reporting](docs/reporting.md). |
| `--no-selftest` | `SelfTestCodeKey` | self-test on | Do not create the hourly self-test function. |
| `--old-captures` | | `mask` | Capture files from before credentials were masked: `mask` rewrites them, `delete` removes them. |
| | `S3PrefixListId` | looked up | The region's S3 managed prefix list, used for the egress rule. |
| | `VpcCidr`, `SubnetCidr`, `AzIndex` | random `10.x.y.0/24`, `0` | Network layout, chosen on the first run. |

### Switching central logging on

Start regional only. When you want a central platform to see the traffic:

```powershell
python scripts/deploy.py --stack honeypot --region eu-north-1 --profile my-profile `
  --log-destination both `
  --central-bucket <central-cloudtrail-bucket> `
  --central-region <its region> `
  --central-account <its 12-digit account id> `
  --central-kms-key <its default KMS key ARN, if any>
```

(The backtick continues a line in PowerShell; use `\` in bash or zsh, or
put it all on one line.)

The instance never writes across accounts. It puts central-stamped files in
`outbox/central/` of its own bucket; a small Lambda function in the stack
(outside the VPC) checks each file and copies it to
`s3://<central bucket>/cygne-app-logs/AWSLogs/<account>/CloudTrail/<region>/...`
with `bucket-owner-full-control`. Its role, stack output
**`CentralWriterRoleArn`**, has exactly `s3:PutObject` on
`<central bucket>/cygne-app-logs/AWSLogs/*` and `kms:GenerateDataKey` on the
given key (through S3 only).

The owner of the central bucket must allow that role to write: give them the
`CentralWriterRoleArn` value. For a Cygne MSS platform, that ARN goes in the
`AppLogWriterPrincipalArns` parameter of its CloudTrail stack, which grants
both the bucket and the key side.

The central copy is optional; the regional bucket keeps working either way.
`--log-destination central` stops the regional `cygne-app-logs/` copy.

## Administer

There is no shell access by design. Every change replaces the instance:

| Task | Command |
| --- | --- |
| Ship new app code | `python scripts/update.py --stack honeypot --region eu-north-1` (keeps captured history) |
| Rotate the operator password | `python scripts/deploy.py --stack honeypot --region eu-north-1 --rotate-password` |
| Fresh instance, nothing changed | `python scripts/deploy.py --stack honeypot --region eu-north-1 --replace` |
| Change any setting | `python scripts/deploy.py ... --<flag> <value>` |
| Remove everything but the bucket | `python scripts/destroy.py --stack honeypot --region eu-north-1` |

Add `--profile NAME` to any of them.

The public IP changes on every replacement. SQLite on the old instance is
gone, but its rows were exported to `captures/` every 5 minutes and on
shutdown.

Where the data is:

```text
s3://honeypot-logs-<account>-<region>/
  AWSLogs/<account>/vpcflowlogs/<region>/YYYY/MM/DD/...   VPC flow logs
  cygne-app-logs/AWSLogs/<account>/CloudTrail/<region>/... access logs
  captures/<instance-id>/YYYY/MM/DD/*.m1.jsonl.gz          full SQLite rows, masked
  status/, selftest/                                       self-test state
  reports/preview/                                         only with --reporting dry-run
  releases/, operator/                                     bundles, credentials
```

To read the instance's boot log without shell access, use the EC2 console's
"Get system log" or `aws ec2 get-console-output --instance-id <id>`.

## Costs

About USD 8.50 a month for one sensor: a `t4g.micro`, a public IPv4 address
and an 8 GB volume. AWS no longer has a 12-month free tier; new accounts get
credits instead. CPU credits are set to `standard`, so a busy instance slows
down instead of billing extra. The breakdown is in [docs/costs.md](docs/costs.md).

## Run it locally

No AWS needed. Requires the `openssl` CLI.

```powershell
pip install -r requirements-dev.txt
python scripts/run_local.py --reset
```

It listens on `http://127.0.0.1:8080` and `https://127.0.0.1:8443`, writes
the would-be S3 objects under `local-run/out/`, keeps SQLite in
`local-run/captures.db`, and puts a throwaway operator password in
`local-run/operator-password.txt`.

## Tests

```powershell
pip install -r requirements-dev.txt
python -m pytest
```

The suite covers: every emitted record and file validated against the
`cygne.access/1` JSON schema; S3 key naming and ordering; the batcher's
once-per-minute and retry rules; the SigV4 signer against the AWS documented
example and botocore; ClientHello parsing, JA3 and JA4; user-agent classes;
login form sanitisation (lengths, charsets, duplicates, content types),
argon2id parameters, per-IP and per-account lockout, CSRF, sessions; an
end-to-end run on real HTTP and TLS listeners (no input reflected, security
headers, HTTPS-only login, the password never stored, console escaping,
masking of every captured password, two installs compared for shared strings,
canary replay, the self-test and report functions, malformed and proxy requests, plain HTTP on 443 and TLS on 80,
capture export); the deploy and destroy scripts against a fake AWS CLI
(call order, `--profile` on every call); the template's security properties and `cfn-lint`; the
central forwarder's validation; Python 3.9 syntax; no dashes, account ids or
keys in the repository.

## Security notes

* Egress: the security group allows only TCP 443 to the region's S3 prefix
  list, and the S3 endpoint policy allows only this stack's bucket. Amazon
  DNS, the instance metadata service and Amazon Time Sync are link-local and
  not filtered by security groups.
* The instance role can write a few prefixes and read a few exact keys of its
  own bucket, only through the VPC endpoint.
* The app runs as an unprivileged user with `CAP_NET_BIND_SERVICE` only and
  a strict systemd sandbox.
* The operator credential, the TLS key, the masking key and everything a visitor
  sees are made per deployment and never stored in this repository or in user data.
* The template leaves the VPC's default security group as AWS creates it
  (unused; CloudFormation cannot edit it without a custom resource).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Report security problems privately, as described in CONTRIBUTING.md. The
accessibility statement is in [ACCESSIBILITY.md](ACCESSIBILITY.md).

## License

[MIT](LICENSE), copyright Cygne Noir Cyber.

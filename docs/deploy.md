# Deploy

```powershell
python scripts/deploy.py --stack honeypot --region eu-north-1 --profile my-profile
```

Run `python scripts/deploy.py --help` for every option. The same command works
in PowerShell, cmd, bash and zsh; on macOS and Linux use `python3` if `python`
is not Python 3.

## Credentials and profiles

Every script takes `--profile NAME` and passes it to each AWS CLI call.

* Access keys: nothing extra to do.
* Assume-role profiles (with or without `mfa_serial`): the first AWS call asks
  for the MFA code on the terminal, and the CLI caches the role credentials.
* IAM Identity Center (SSO) profiles: sign in first with
  `aws sso login --profile NAME`.

Without `--profile` the CLI uses `AWS_PROFILE`, then the default profile.
`aws sts get-caller-identity --profile NAME` shows which account a profile
reaches.

## What happens

1. The stack is created without an instance: VPC, subnet, internet gateway,
   S3 gateway endpoint, security group, flow log, the log bucket and the
   instance role.
2. An operator credential is generated on your machine. Only the username and
   the argon2id hash are uploaded, to a key only the instance role can read.
3. The release bundle (app, installer, wheels) is built reproducibly and
   uploaded to `releases/<sha256>.tar.gz`.
4. The DB-IP location and network databases for the current month are
   downloaded on your machine, checked, and uploaded to `geo/` (skipped when
   they are already there, or with `--no-geo`).
5. The AbuseIPDB lookup function code is uploaded to `lambda/` (skipped with
   `--no-abuseipdb`).
6. The stack is updated with the release, credential and database keys. The
   instance boots, fetches them through the S3 endpoint, checks the bundle
   hash, installs and starts.

## Switching central logging on

Start regional only. When a central platform should see the traffic:

```powershell
python scripts/deploy.py --stack honeypot --region eu-north-1 --profile my-profile --log-destination both --central-bucket <bucket> --central-region <region> --central-account <12-digit account> --central-kms-key <key arn>
```

The instance never writes across accounts. It puts central-stamped files in
`outbox/central/` of its own bucket; a small Lambda function outside the VPC
validates each file and copies it to the central bucket with
`bucket-owner-full-control`. Give the owner of the central bucket the
`CentralWriterRoleArn` stack output so they can allow that role to write.
`--log-destination central` stops the regional `cygne-app-logs/` copy.

## Administration

There is no shell access by design. Every change replaces the instance.

| Task | Command |
| --- | --- |
| Ship new app code | `python scripts/update.py --stack honeypot --region eu-north-1` |
| Rotate the operator password | `python scripts/deploy.py --stack honeypot --region eu-north-1 --rotate-password` |
| Fresh instance, nothing changed | `python scripts/deploy.py --stack honeypot --region eu-north-1 --replace` |
| Change any setting | `python scripts/deploy.py ... --<flag> <value>` |
| Remove everything but the bucket | `python scripts/destroy.py --stack honeypot --region eu-north-1` |

Add `--profile NAME` to any of them. The public IP changes on every
replacement. To read the instance's boot log, use the EC2 console's "Get system
log" or `aws ec2 get-console-output --instance-id <id>`.

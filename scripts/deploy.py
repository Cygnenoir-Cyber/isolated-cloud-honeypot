#!/usr/bin/env python3
"""Deploy or update the isolated cloud honeypot with your own AWS credentials.

    python scripts/deploy.py --stack honeypot --region eu-north-1 [--profile NAME] [options]

Works the same on Windows (PowerShell or cmd), macOS and Linux. Needs the
AWS CLI v2 on PATH and Python 3.9+ with argon2-cffi.

First run: creates the stack without an instance (VPC, bucket, flow logs),
makes the operator credential, uploads the release bundle and the credential
to the new bucket, then updates the stack so the instance boots. Later runs:
build the bundle again (same bytes, same key if nothing changed) and update
the stack. Any change to the release, credential or configuration replaces
the instance.

Credentials: --profile NAME uses that AWS CLI profile (from
~/.aws/config or %USERPROFILE%\\.aws\\config, SSO profiles included). Without
it the CLI uses AWS_PROFILE, then the default profile.

Options other than --stack and --region are optional; omitted settings keep
the stack's current value (the template default on the first run).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import secrets
import string
import subprocess  # nosec B404 - fixed commands, no shell
import sys
import tempfile
from importlib.util import find_spec
from typing import Callable, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_lambda
import clean_captures
import geo_db
from _aws import Aws, AwsError, check_stack_name

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE = os.path.join(ROOT, "cloudformation", "honeypot.yaml")
BUILD_DIR = os.path.join(ROOT, "build")
AMI_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
AMI_ARM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"

# flag -> template parameter
SETTINGS = (
    ("log_destination", "LogDestination"),
    ("central_bucket", "CentralBucketName"),
    ("central_region", "CentralBucketRegion"),
    ("central_account", "CentralAccountId"),
    ("central_kms_key", "CentralKmsKeyArn"),
    ("instance_type", "InstanceType"),
    ("site_name", "SiteName"),
    ("target", "AppTarget"),
    ("env", "AppEnv"),
    ("bucket_prefix", "BucketNamePrefix"),
    ("retention_days", "LogRetentionDays"),
    ("log_readers", "LogReaderPrincipalArns"),
    ("abuseipdb_daily_budget", "AbuseIpdbDailyBudget"),
)

# build_bundle(wheels_dir) -> (path, sha256)
BundleFn = Callable[[Optional[str]], tuple[str, str]]
# make_credential(out_path, password_file)
CredentialFn = Callable[[str, Optional[str]], None]
# ensure_geo_dbs(aws, bucket, cache_dir, now) -> (city_key, asn_key), ("", "") if unavailable
GeoFn = Callable[[Aws, str, str, datetime.datetime], tuple[str, str]]
# build_intel_zip(out_dir) -> (path, sha256)
LambdaFn = Callable[[str], tuple[str, str]]
# build_zip(name, out_dir) -> (path, sha256)
ZipFn = Callable[[str, str], tuple[str, str]]


def say(msg: str) -> None:
    print(msg, flush=True)


def build_bundle(wheels_dir: str | None) -> tuple[str, str]:
    cmd = [sys.executable, os.path.join(ROOT, "scripts", "build_bundle.py")]
    if wheels_dir:
        cmd += ["--wheels-dir", wheels_dir]
    p = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, check=False)  # nosec B603 - fixed command, no shell
    if p.returncode != 0:
        raise AwsError("building the release bundle failed")
    info = json.loads(p.stdout.strip().splitlines()[-1])
    return info["path"], info["sha256"]


def make_credential(out_path: str, password_file: str | None) -> None:
    cmd = [sys.executable, os.path.join(ROOT, "scripts", "make_credential.py"), "--out", out_path]
    if password_file:
        cmd += ["--password-file", password_file]
    # stderr stays on the terminal: that is where the password is shown once.
    if subprocess.run(cmd, check=False).returncode != 0:  # nosec B603 - fixed command, no shell
        raise AwsError("making the operator credential failed")


def daily_budget(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        n = 0
    if not 1 <= n <= 1000:
        raise argparse.ArgumentTypeError("must be a whole number from 1 to 1000")
    return n


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="deploy.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stack", required=True, help="CloudFormation stack name")
    ap.add_argument("--region", required=True, help="region to deploy into")
    ap.add_argument("--profile", help="AWS CLI profile (default: AWS_PROFILE, then the default profile)")
    g = ap.add_argument_group("settings (template parameters)")
    g.add_argument("--log-destination", choices=("regional", "central", "both"))
    g.add_argument("--central-bucket", help="central CloudTrail bucket (another account)")
    g.add_argument("--central-region", help="region of that bucket and its trail")
    g.add_argument("--central-account", help="12-digit account id of that trail")
    g.add_argument("--central-kms-key", help="default encryption key ARN of that bucket (if SSE-KMS)")
    g.add_argument("--instance-type", choices=("t2.micro", "t3.micro", "t3.small", "t4g.micro", "t4g.small"))
    g.add_argument("--site-name", help="fictional product name on the public UI")
    g.add_argument("--target", help="cygne.access/1 target (default honeypot)")
    g.add_argument("--env", help="cygne.access/1 env (default prod)")
    g.add_argument("--bucket-prefix", help="regional bucket is PREFIX-ACCOUNT-REGION")
    g.add_argument("--retention-days", help="days to keep logs in the regional bucket")
    g.add_argument("--log-readers", help="comma-separated principal ARNs allowed to read the regional logs")
    g.add_argument("--abuseipdb-daily-budget", type=daily_budget, metavar="N",
                   help="AbuseIPDB checks per day, 1 to 1000 (default 900)")
    a = ap.add_argument_group("actions")
    a.add_argument("--rotate-password", action="store_true",
                   help="new operator credential (replaces the instance)")
    a.add_argument("--password-file", help="write a new password to this file instead of the terminal")
    a.add_argument("--replace", action="store_true", help="replace the instance with no other change")
    a.add_argument("--no-instance", action="store_true", help="create or update the infrastructure only")
    a.add_argument("--wheels-dir", help="pre-downloaded wheels as DIR/<arch>/*.whl")
    a.add_argument("--no-geo", action="store_true",
                   help="run without the offline location databases (no map, no locations)")
    a.add_argument("--no-abuseipdb", action="store_true",
                   help="do not create the AbuseIPDB lookup function")
    a.add_argument("--no-selftest", action="store_true",
                   help="do not create the hourly self-test function")
    a.add_argument("--reporting", choices=("off", "dry-run", "on"),
                   help="shared intelligence reports. off (the default) creates nothing; dry-run writes what "
                        "would be sent to reports/preview/ in your own bucket. on is not available yet: it will "
                        "be required once the platform is live")
    a.add_argument("--old-captures", choices=("mask", "delete"), default="mask",
                   help="capture files from before credentials were masked: rewrite them masked (default) "
                        "or delete them")
    return ap.parse_args(argv)


def new_sensor_id() -> str:
    """Local until the platform hands out contributor ids."""
    alphabet = string.ascii_lowercase + string.digits
    return "cn-" + "".join(secrets.choice(alphabet) for _ in range(8)) + "-s01"


def random_network() -> list[str]:
    """A private /24 for a new VPC, so installs do not share an address range."""
    net = f"10.{secrets.randbelow(256)}.{secrets.randbelow(256)}.0"
    return [f"VpcCidr={net}/24", f"SubnetCidr={net}/{secrets.choice((25, 26, 27))}"]


def setting_overrides(args: argparse.Namespace) -> list[str]:
    out = [f"{param}={getattr(args, attr)}" for attr, param in SETTINGS
           if getattr(args, attr) is not None]
    if args.instance_type:
        out.append("ImageId=" + (AMI_ARM if args.instance_type.startswith("t4g.") else AMI_X86))
    return out


def deploy(args: argparse.Namespace, aws: Aws, bundle_fn: BundleFn = build_bundle,
           credential_fn: CredentialFn = make_credential,
           now: Callable[[], datetime.datetime] = lambda: datetime.datetime.now(datetime.timezone.utc),
           geo_fn: GeoFn = geo_db.ensure_geo_dbs,
           lambda_fn: LambdaFn = build_lambda.build_intel_zip,
           zip_fn: ZipFn = build_lambda.build_zip) -> None:
    check_stack_name(args.stack)
    if args.reporting == "on":
        raise AwsError("--reporting on is not available yet: the platform does not accept reports today. "
                       "Use --reporting dry-run to see what would be sent")
    if args.password_file and os.path.exists(args.password_file):
        raise AwsError(f"{args.password_file} already exists; pick a new path")
    stack = args.stack
    overrides = setting_overrides(args)
    aws.check_cli_v2()

    say("== account and region")
    account = aws.account()
    say(f"   account {account}, region {aws.region}, stack {stack}"
        + (f", profile {aws.profile}" if aws.profile else ""))

    prefix_list = aws.text("ec2", "describe-managed-prefix-lists",
                           "--filters", f"Name=prefix-list-name,Values=com.amazonaws.{aws.region}.s3",
                           "--query", "PrefixLists[0].PrefixListId")
    if not prefix_list.startswith("pl-"):
        raise AwsError(f"could not find the S3 prefix list in {aws.region}")

    def cfn_deploy(extra: list[str]) -> None:
        aws.stream("cloudformation", "deploy", "--stack-name", stack, "--template-file", TEMPLATE,
                   "--capabilities", "CAPABILITY_IAM", "--no-fail-on-empty-changeset",
                   "--parameter-overrides", f"S3PrefixListId={prefix_list}", *overrides, *extra)

    if not aws.stack_exists(stack):
        say("== creating the stack without an instance (bucket, VPC, flow logs)")
        cfn_deploy(random_network())
    bucket = aws.stack_output(stack, "BucketName")
    if not bucket:
        raise AwsError("stack has no BucketName output")
    say(f"   bucket {bucket}")

    if args.no_instance:
        say("== updating infrastructure only")
        cfn_deploy(["ReleaseKey=", "ReleaseSha256=", "CredentialKey="])
        clean_captures.clean(aws, bucket, args.old_captures == "delete", say)
        return

    def upload_zip(path: str, key: str) -> None:
        if aws.ok("s3api", "head-object", "--bucket", bucket, "--key", key):
            say(f"   already uploaded: {key}")
        else:
            aws.text("s3api", "put-object", "--bucket", bucket, "--key", key,
                     "--body", path, "--content-type", "application/zip")
            say(f"   uploaded {key}")

    say("== building the release bundle")
    bundle_path, release_sha = bundle_fn(args.wheels_dir)
    release_key = f"releases/{release_sha}.tar.gz"
    if aws.ok("s3api", "head-object", "--bucket", bucket, "--key", release_key):
        say(f"   release already uploaded: {release_key}")
    else:
        aws.text("s3api", "put-object", "--bucket", bucket, "--key", release_key,
                 "--body", bundle_path, "--content-type", "application/gzip")
        say(f"   uploaded {release_key}")

    lookups: list[str] = []
    if args.no_geo:
        lookups += ["GeoCityDbKey=", "GeoAsnDbKey="]
    else:
        say("== location databases (DB-IP Lite)")
        try:
            city_key, asn_key = geo_fn(aws, bucket, os.path.join(BUILD_DIR, "geo"), now())
        except Exception as exc:  # noqa: BLE001 - any download or validation failure
            say(f"   location databases could not be downloaded: {exc}; keeping the current setting")
            city_key = asn_key = None
        if city_key and asn_key:
            lookups += [f"GeoCityDbKey={city_key}", f"GeoAsnDbKey={asn_key}"]
            say(f"   {city_key}, {asn_key}")
        elif city_key is not None:
            say("   not available now; keeping the current setting")

    if args.no_abuseipdb:
        lookups.append("IntelCodeKey=")
    else:
        say("== AbuseIPDB lookup function code")
        zip_path, zip_sha = lambda_fn(BUILD_DIR)
        intel_key = f"lambda/abuseipdb-intel-{zip_sha}.zip"
        upload_zip(zip_path, intel_key)
        lookups.append(f"IntelCodeKey={intel_key}")

    if args.no_selftest:
        lookups.append("SelfTestCodeKey=")
    else:
        say("== self-test function code")
        zip_path, zip_sha = zip_fn("selftest", BUILD_DIR)
        upload_zip(zip_path, f"lambda/selftest-{zip_sha}.zip")
        lookups.append(f"SelfTestCodeKey=lambda/selftest-{zip_sha}.zip")

    if not aws.stack_param(stack, "SensorId"):
        lookups.append("SensorId=" + new_sensor_id())
    reporting = args.reporting or aws.stack_param(stack, "Reporting") or "off"
    if reporting == "dry-run":
        say("== reporting function code (dry-run: previews in your own bucket, nothing is sent)")
        zip_path, zip_sha = zip_fn("report", BUILD_DIR)
        upload_zip(zip_path, f"lambda/report-{zip_sha}.zip")
        lookups += ["Reporting=dry-run", f"ReportCodeKey=lambda/report-{zip_sha}.zip"]
    else:
        say("== reporting is off: nothing is shared. Later versions will require it; see the README")
        lookups += ["Reporting=off", "ReportCodeKey="]

    credential_key = aws.stack_param(stack, "CredentialKey")
    if args.rotate_password or not credential_key:
        say("== new operator credential")
        stamp = now().strftime("%Y%m%dT%H%M%SZ")
        credential_key = f"operator/credential-{stamp}-{secrets.token_hex(6)}.json"
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "credential.json")
            credential_fn(path, args.password_file)
            aws.text("s3api", "put-object", "--bucket", bucket, "--key", credential_key,
                     "--body", path, "--content-type", "application/json")
        say(f"   uploaded {credential_key} (username and argon2id hash only)")

    extra = [f"ReleaseKey={release_key}", f"ReleaseSha256={release_sha}", f"CredentialKey={credential_key}"]
    extra += lookups
    if args.replace:
        extra.append("ReplacementToken=" + now().strftime("%Y%m%d%H%M%S"))

    say("== deploying (a changed release, credential or setting replaces the instance)")
    cfn_deploy(extra)

    # After the old instance is gone: it could still write unmasked files.
    say("== capture files from before credentials were masked")
    if not clean_captures.clean(aws, bucket, args.old_captures == "delete", say):
        say("   none")

    say("== outputs")
    aws.stream("cloudformation", "describe-stacks", "--stack-name", stack,
               "--query", "Stacks[0].Outputs[].[OutputKey,OutputValue]", "--output", "table")
    say("")
    say("The instance needs a few minutes to boot. Then open the OperatorConsoleUrl")
    say("above (self-signed certificate) and sign in with the operator credential.")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if not args.no_instance and find_spec("argon2") is None:
            raise AwsError(f"python argon2-cffi is required: {sys.executable} -m pip install argon2-cffi")
        deploy(args, Aws(args.region, args.profile))
    except AwsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())

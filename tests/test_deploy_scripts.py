"""deploy.py and destroy.py against a fake AWS CLI: call order, flags, --profile."""

from __future__ import annotations

import datetime
import gzip
import importlib.util
import json
import os
import pathlib
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")


def load(name):
    if SCRIPTS not in sys.path:
        sys.path.insert(0, SCRIPTS)
    spec = importlib.util.spec_from_file_location(f"hp_script_{name}", os.path.join(SCRIPTS, f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


deploy_mod = load("deploy")
destroy_mod = load("destroy")
aws_mod = sys.modules["_aws"]  # the very module both scripts imported

NOW = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)


class FakeCli:
    lose = ()  # uploads that never arrive
    """Plays the AWS CLI. State: does the stack exist, which keys are in the bucket."""

    def __init__(self, stack_exists=False, credential_key="", release_uploaded=False,
                 version="aws-cli/2.17.0 Python/3.12.6 Windows/11 exe/AMD64"):
        self.calls = []
        self.version_checks = 0
        self.modes = []
        self.version = version
        self.stack_exists = stack_exists
        self.credential_key = credential_key
        self.release_uploaded = release_uploaded
        self.params = {}
        self.objects = {}  # captures/ keys -> bytes

    def __call__(self, argv, mode):
        assert mode in ("capture", "stdout", "terminal"), mode
        self.modes.append(mode)
        if argv == ["aws", "--version"]:
            self.version_checks += 1
            return 0, self.version + "\n", ""
        self.calls.append(list(argv))
        assert argv[0] == "aws"
        args = argv[argv.index("--region") + 2:]
        if "--profile" in args[:2]:
            args = args[2:]
        cmd = tuple(args[:2])
        if cmd == ("sts", "get-caller-identity"):
            return 0, "123456789012\n", ""
        if cmd == ("ec2", "describe-managed-prefix-lists"):
            return 0, "pl-0abc123\r\n", ""
        if cmd == ("cloudformation", "describe-stacks"):
            if not self.stack_exists:
                return 254, "", "Stack with id x does not exist"
            query = args[args.index("--query") + 1] if "--query" in args else ""
            if "BucketName" in query:
                return 0, "honeypot-logs-123456789012-eu-north-1\n", ""
            if "CredentialKey" in query:
                return 0, (self.credential_key or "None") + "\n", ""
            for name, value in self.params.items():
                if f"ParameterKey=='{name}'" in query:
                    return 0, value + "\n", ""
            return 0, "", ""
        if cmd == ("s3api", "list-objects-v2"):
            return 0, ("\t".join(sorted(self.objects)) or "None") + "\n", ""
        if cmd == ("s3api", "delete-objects"):
            path = args[args.index("--delete") + 1]
            assert path.startswith("file://")
            for o in json.loads(pathlib.Path(path[7:]).read_text(encoding="utf-8"))["Objects"]:
                del self.objects[o["Key"]]
            return 0, "None\n", ""
        if cmd == ("s3", "cp"):
            src, dst = args[2], args[3]
            if src.startswith("s3://"):
                for key, body in self.objects.items():
                    if not key.endswith(".m1.jsonl.gz"):
                        p = os.path.join(dst, *key.split("/")[1:])
                        os.makedirs(os.path.dirname(p), exist_ok=True)
                        pathlib.Path(p).write_bytes(body)
            else:
                for d, _, names in os.walk(src):
                    for n in names:
                        p = os.path.join(d, n)
                        key = "captures/" + os.path.relpath(p, src).replace(os.sep, "/")
                        if key not in self.lose:
                            self.objects[key] = pathlib.Path(p).read_bytes()
            return 0, "", ""
        if cmd == ("cloudformation", "deploy"):
            self.stack_exists = True
            return 0, "", ""
        if cmd == ("s3api", "head-object"):
            return (0, "{}", "") if self.release_uploaded else (254, "", "Not Found")
        if cmd == ("s3api", "put-object"):
            body = args[args.index("--body") + 1]
            assert os.path.isfile(body), body
            return 0, '"etag"\n', ""
        if cmd[0] == "cloudformation" and cmd[1] in ("delete-stack", "wait"):
            return 0, "", ""
        raise AssertionError(f"unexpected call {argv}")

    def named(self, *cmd):
        return [c for c in self.calls if tuple(self.strip(c)[:len(cmd)]) == cmd]

    @staticmethod
    def strip(argv):
        args = argv[argv.index("--region") + 2:]
        return args[2:] if args[:1] == ["--profile"] else args


def overrides(call):
    i = call.index("--parameter-overrides")
    return dict(x.split("=", 1) for x in call[i + 1:])


CITY = "geo/dbip-city-lite-2026-01.mmdb"
ASN = "geo/dbip-asn-lite-2026-01.mmdb"
SELFTEST_KEY = "lambda/selftest-" + "ef" * 32 + ".zip"
INTEL_KEY = "lambda/abuseipdb-intel-" + "cd" * 32 + ".zip"


def run_deploy(argv, cli, profile=None, made=None, geo=(CITY, ASN), lookups=None):
    args = deploy_mod.parse_args(argv)
    aws = aws_mod.Aws(args.region, args.profile, runner=cli)

    def geo_fn(aws_, bucket, cache_dir, now):
        if lookups is not None:
            lookups.append(("geo", bucket, now))
        return geo

    def lambda_fn(out_dir):
        if lookups is not None:
            lookups.append(("lambda", out_dir))
        return __file__, "cd" * 32

    def bundle(wheels_dir):
        return __file__, "ab" * 32

    def credential(path, password_file):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"username": "op-test", "hash": "x"}, fh)
        if made is not None:
            made.append((path, password_file))

    deploy_mod.deploy(args, aws, bundle_fn=bundle, credential_fn=credential, now=lambda: NOW,
                      geo_fn=geo_fn, lambda_fn=lambda_fn, zip_fn=lambda name, out: (__file__, "ef" * 32))
    return args


BASE = ["--stack", "honeypot", "--region", "eu-north-1"]


def test_profile_goes_on_every_call():
    cli = FakeCli()
    run_deploy([*BASE, "--profile", "honeypot-admin"], cli)
    assert cli.calls
    for call in cli.calls:
        assert call[:5] == ["aws", "--region", "eu-north-1", "--profile", "honeypot-admin"], call


def test_no_profile_leaves_the_cli_default():
    cli = FakeCli()
    run_deploy(BASE, cli)
    assert all("--profile" not in c for c in cli.calls)


def test_first_run_creates_then_deploys_with_release_and_credential(capsys):
    cli = FakeCli()
    made = []
    run_deploy(BASE, cli, made=made)
    deploys = cli.named("cloudformation", "deploy")
    assert len(deploys) == 2
    first, second = overrides(deploys[0]), overrides(deploys[1])
    assert set(first) == {"S3PrefixListId", "VpcCidr", "SubnetCidr"}  # no instance yet
    assert first["VpcCidr"].startswith("10.") and first["VpcCidr"].endswith(".0/24")
    assert first["SubnetCidr"].split("/")[0] == first["VpcCidr"].split("/")[0]
    assert "VpcCidr" not in second  # chosen once, kept for good
    assert second["ReleaseKey"] == "releases/" + "ab" * 32 + ".tar.gz"
    assert second["ReleaseSha256"] == "ab" * 32
    assert second["CredentialKey"].startswith("operator/credential-20260102T030405Z-")
    assert "ReplacementToken" not in second
    assert len(made) == 1
    keys = [c[c.index("--key") + 1] for c in cli.named("s3api", "put-object")]
    assert keys == [second["ReleaseKey"], INTEL_KEY, SELFTEST_KEY, second["CredentialKey"]]
    # the temporary credential file is gone afterwards
    assert not os.path.exists(made[0][0])
    assert "--capabilities" in deploys[1] and "CAPABILITY_IAM" in deploys[1]


def test_update_keeps_credential_and_skips_uploaded_release():
    cli = FakeCli(stack_exists=True, credential_key="operator/credential-old.json", release_uploaded=True)
    made = []
    run_deploy(BASE, cli, made=made)
    deploys = cli.named("cloudformation", "deploy")
    assert len(deploys) == 1
    assert overrides(deploys[0])["CredentialKey"] == "operator/credential-old.json"
    assert made == []
    assert cli.named("s3api", "put-object") == []


def test_rotate_password_makes_a_new_credential(tmp_path):
    cli = FakeCli(stack_exists=True, credential_key="operator/credential-old.json", release_uploaded=True)
    made = []
    pw = str(tmp_path / "pw.txt")
    run_deploy([*BASE, "--rotate-password", "--password-file", pw], cli, made=made)
    assert made and made[0][1] == pw
    key = overrides(cli.named("cloudformation", "deploy")[0])["CredentialKey"]
    assert key != "operator/credential-old.json" and key.startswith("operator/credential-")


def test_password_file_must_not_exist(tmp_path):
    pw = tmp_path / "pw.txt"
    pw.write_text("x")
    with pytest.raises(aws_mod.AwsError):
        run_deploy([*BASE, "--rotate-password", "--password-file", str(pw)], FakeCli(stack_exists=True))


def test_replace_adds_a_token():
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json", release_uploaded=True)
    run_deploy([*BASE, "--replace"], cli)
    assert overrides(cli.named("cloudformation", "deploy")[0])["ReplacementToken"] == "20260102030405"


def test_no_instance_clears_release():
    cli = FakeCli(stack_exists=True)
    run_deploy([*BASE, "--no-instance"], cli)
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert ov["ReleaseKey"] == "" and ov["CredentialKey"] == ""
    assert cli.named("s3api", "put-object") == []


def test_settings_map_to_parameters():
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json", release_uploaded=True)
    run_deploy(
        [
            *BASE,
            "--log-destination",
            "both",
            "--central-bucket",
            "central-trail",
            "--central-region",
            "us-east-1",
            "--central-account",
            "111111111111",
            "--central-kms-key",
            "arn:aws:kms:us-east-1:111111111111:key/abc",
            "--instance-type",
            "t4g.micro",
            "--site-name",
            "Acme Data Exchange",
            "--retention-days",
            "30",
        ],
        cli,
    )
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert ov["LogDestination"] == "both"
    assert ov["CentralBucketName"] == "central-trail"
    assert ov["CentralBucketRegion"] == "us-east-1"
    assert ov["CentralAccountId"] == "111111111111"
    assert ov["InstanceType"] == "t4g.micro"
    assert ov["ImageId"].endswith("arm64")
    assert ov["SiteName"] == "Acme Data Exchange"  # one argv item, no shell splitting
    assert ov["LogRetentionDays"] == "30"


def test_x86_instance_type_picks_x86_image():
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json", release_uploaded=True)
    run_deploy([*BASE, "--instance-type", "t3.micro"], cli)
    assert overrides(cli.named("cloudformation", "deploy")[0])["ImageId"].endswith("x86_64")


@pytest.mark.parametrize("argv", [
    ["--stack", "bad name", "--region", "eu-north-1"],
    ["--stack", "honeypot", "--region", "Europe"],
    ["--stack", "honeypot", "--region", "eu-north-1", "--profile", "has space"],
], ids=["stack", "region", "profile"])
def test_bad_names_are_refused_before_any_call(argv):
    cli = FakeCli()
    with pytest.raises(aws_mod.AwsError):
        run_deploy(argv, cli)
    assert cli.calls == []


def test_missing_aws_cli_is_a_clear_error(monkeypatch):
    monkeypatch.setattr(aws_mod.shutil, "which", lambda name: None)
    with pytest.raises(aws_mod.AwsError, match="AWS CLI"):
        aws_mod.subprocess_runner(["aws", "sts", "get-caller-identity"], True)


def test_destroy_needs_the_typed_stack_name(capsys):
    cli = FakeCli(stack_exists=True)
    aws = aws_mod.Aws("eu-north-1", "honeypot-admin", runner=cli)
    assert destroy_mod.destroy("honeypot", aws, ask=lambda prompt: "nope") is False
    assert cli.named("cloudformation", "delete-stack") == []
    assert destroy_mod.destroy("honeypot", aws, ask=lambda prompt: "honeypot") is True
    assert len(cli.named("cloudformation", "delete-stack")) == 1
    assert len(cli.named("cloudformation", "wait")) == 1
    assert all(c[3:5] == ["--profile", "honeypot-admin"] for c in cli.calls)
    assert "--profile honeypot-admin" in capsys.readouterr().out


def test_help_runs_without_aws(capsys):
    with pytest.raises(SystemExit) as exc:
        deploy_mod.parse_args(["--help"])
    assert exc.value.code == 0
    assert "--profile" in capsys.readouterr().out


def test_first_call_checks_for_cli_v2():
    cli = FakeCli()
    run_deploy(BASE, cli)
    assert cli.version_checks == 1


@pytest.mark.parametrize("version", [
    "aws-cli/1.44.56 Python/3.12.6 Windows/11 botocore/1.42.66",
    "",
], ids=["v1", "unknown"])
def test_cli_v1_is_refused_before_any_aws_call(version):
    cli = FakeCli(version=version)
    with pytest.raises(aws_mod.AwsError, match="v2"):
        run_deploy([*BASE, "--profile", "mss"], cli)
    assert cli.calls == []
    aws = aws_mod.Aws("eu-north-1", "mss", runner=FakeCli(version=version))
    with pytest.raises(aws_mod.AwsError, match="v2"):
        destroy_mod.destroy("honeypot", aws, ask=lambda prompt: "honeypot")


def test_first_credential_call_leaves_the_mfa_prompt_on_the_terminal():
    # An assume-role profile with mfa_serial prompts on the first call; it must
    # not be swallowed by a captured stderr.
    cli = FakeCli()
    run_deploy([*BASE, "--profile", "mss"], cli)
    assert cli.named("sts", "get-caller-identity") == [cli.calls[0]]
    assert cli.modes[:2] == ["capture", "stdout"]  # version check, then identity


def test_failed_credentials_stop_before_anything_else():
    class NoCreds(FakeCli):
        def __call__(self, argv, mode):
            if "get-caller-identity" in argv:
                self.calls.append(list(argv))
                return 255, "", ""
            return super().__call__(argv, mode)
    cli = NoCreds()
    with pytest.raises(aws_mod.AwsError, match="profile mss"):
        run_deploy([*BASE, "--profile", "mss"], cli)
    assert len(cli.calls) == 1


def test_lookups_pass_geo_and_function_keys():
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json")
    seen = []
    run_deploy([*BASE, "--abuseipdb-daily-budget", "500"], cli, lookups=seen)
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert ov["GeoCityDbKey"] == CITY and ov["GeoAsnDbKey"] == ASN
    assert ov["IntelCodeKey"] == INTEL_KEY
    assert ov["AbuseIpdbDailyBudget"] == "500"
    assert seen[0] == ("geo", "honeypot-logs-123456789012-eu-north-1", NOW) and seen[1][0] == "lambda"
    put = [c for c in cli.named("s3api", "put-object") if INTEL_KEY in c]
    assert put and put[0][put[0].index("--content-type") + 1] == "application/zip"


def test_geo_unavailable_keeps_current_setting():
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json", release_uploaded=True)
    run_deploy(BASE, cli, geo=("", ""))
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert "GeoCityDbKey" not in ov and "GeoAsnDbKey" not in ov
    assert ov["IntelCodeKey"] == INTEL_KEY


def test_geo_download_failure_keeps_current_setting(capsys):
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json", release_uploaded=True)
    args = deploy_mod.parse_args(BASE)
    aws = aws_mod.Aws(args.region, args.profile, runner=cli)

    def geo_fn(aws_, bucket, cache_dir, now):
        raise sys.modules["geo_db"].GeoDbError("download of x failed: HTTP 503")

    deploy_mod.deploy(args, aws, bundle_fn=lambda w: (__file__, "ab" * 32),
                      credential_fn=lambda p, f: pathlib.Path(p).write_text("{}", encoding="utf-8"), now=lambda: NOW,
                      geo_fn=geo_fn, lambda_fn=lambda d: (__file__, "cd" * 32),
                      zip_fn=lambda n, d: (__file__, "ef" * 32))
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert "GeoCityDbKey" not in ov and "GeoAsnDbKey" not in ov
    out = capsys.readouterr().out
    assert (
        "location databases could not be downloaded: download of x failed: HTTP 503; keeping the current setting" in out
    )


def test_no_geo_and_no_abuseipdb_clear_the_keys():
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json", release_uploaded=True)
    seen = []
    run_deploy([*BASE, "--no-geo", "--no-abuseipdb"], cli, lookups=seen)
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert ov["GeoCityDbKey"] == "" and ov["GeoAsnDbKey"] == "" and ov["IntelCodeKey"] == ""
    assert seen == []


@pytest.mark.parametrize("bad", ["0", "1001", "many"])
def test_daily_budget_range(bad, capsys):
    with pytest.raises(SystemExit):
        deploy_mod.parse_args([*BASE, "--abuseipdb-daily-budget", bad])


def test_default_hooks_are_the_script_modules():
    import inspect
    params = inspect.signature(deploy_mod.deploy).parameters
    assert params["geo_fn"].default is sys.modules["geo_db"].ensure_geo_dbs
    assert params["lambda_fn"].default is sys.modules["build_lambda"].build_intel_zip


# -- reporting, sensor id, self-test -------------------------------------------------

def upgraded(**params):
    cli = FakeCli(stack_exists=True, credential_key="operator/c.json", release_uploaded=False)
    cli.params = params
    return cli


def test_reporting_is_off_by_default_and_uploads_nothing_for_it():
    for cli in (FakeCli(), upgraded(Reporting="off")):
        run_deploy(BASE, cli)
        ov = overrides(cli.named("cloudformation", "deploy")[-1])
        assert ov["Reporting"] == "off" and ov["ReportCodeKey"] == ""
        assert not [c for c in cli.named("s3api", "put-object") if "lambda/report" in " ".join(c)]


def test_dry_run_stays_on_across_updates_until_switched_off():
    cli = upgraded()
    run_deploy([*BASE, "--reporting", "dry-run"], cli)
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert ov["Reporting"] == "dry-run" and ov["ReportCodeKey"].startswith("lambda/report-")
    cli = upgraded(Reporting="dry-run")
    run_deploy(BASE, cli)
    assert overrides(cli.named("cloudformation", "deploy")[0])["Reporting"] == "dry-run"
    cli = upgraded(Reporting="dry-run")
    run_deploy([*BASE, "--reporting", "off"], cli)
    assert overrides(cli.named("cloudformation", "deploy")[0])["Reporting"] == "off"


def test_reporting_on_is_refused_before_any_call():
    cli = FakeCli()
    with pytest.raises(aws_mod.AwsError, match="not available yet"):
        run_deploy([*BASE, "--reporting", "on"], cli)
    assert cli.calls == []


def test_sensor_id_is_made_once():
    cli = upgraded()
    run_deploy(BASE, cli)
    sid = overrides(cli.named("cloudformation", "deploy")[0])["SensorId"]
    assert re.match(r"^cn-[a-z0-9]{8}-s01$", sid)
    cli = upgraded(SensorId=sid)
    run_deploy(BASE, cli)
    assert "SensorId" not in overrides(cli.named("cloudformation", "deploy")[0])


def test_update_keeps_instance_type_and_network():
    cli = upgraded()
    run_deploy(BASE, cli)
    ov = overrides(cli.named("cloudformation", "deploy")[0])
    assert not {"InstanceType", "ImageId", "VpcCidr", "SubnetCidr", "SiteName"} & set(ov)


# -- old capture files -----------------------------------------------------------------

OLD = "captures/i-1/2026/01/02/requests_20260102T000000Z_aa.jsonl.gz"
OLD_CONN = "captures/i-1/2026/01/02/connections_20260102T000000Z_aa.jsonl.gz"
CLEAN = "captures/i-1/2026/01/02/requests_20260102T000500Z_bb.m1.jsonl.gz"
PASSWORD = "hunter2-Tr0ub4dor"


def with_old_files():
    cli = upgraded()
    rec = {"id": 1, "ts": 1.0, "listener": "http", "src_ip": "8.8.8.8", "method": "POST", "path": "/login",
           "headers": [["Authorization", "Bearer " + PASSWORD]], "body_sample": "username=bob&password=" + PASSWORD,
           "attempted_user": "bob@corp.example", "record_kind": "requests"}
    odd = dict(rec, body_sample="line \x85 end \u2028")  # characters str.splitlines would cut at
    lines = [json.dumps(r, ensure_ascii=False) for r in (rec, odd)] + ["{broken " + PASSWORD]
    cli.objects = {OLD: gzip.compress("\n".join(lines).encode()), OLD_CONN: gzip.compress(b'{"ts":1}\n'),
                   CLEAN: b"left alone", "captures/notes.txt": b"not ours"}
    return cli


def test_update_masks_old_capture_files(capsys):
    cli = with_old_files()
    run_deploy(BASE, cli)
    assert set(cli.objects) == {OLD.replace(".jsonl", ".m1.jsonl"), OLD_CONN.replace(".jsonl", ".m1.jsonl"),
                                CLEAN, "captures/notes.txt"}
    text = gzip.decompress(cli.objects[OLD.replace(".jsonl", ".m1.jsonl")]).decode()
    assert PASSWORD not in text and "bob@" not in text and f"masked:{len(PASSWORD)}:" in text
    assert len(text.strip().split("\n")) == 2 and "8.8.8.8" in text
    assert cli.objects[CLEAN] == b"left alone"
    assert "1 unreadable lines dropped" in capsys.readouterr().out
    # cleaned after the stack update, when the old instance is gone
    names = [tuple(cli.strip(c)[:2]) for c in cli.calls]
    assert names.index(("cloudformation", "deploy")) < names.index(("s3api", "delete-objects"))


def test_old_captures_can_be_deleted_instead():
    cli = with_old_files()
    run_deploy([*BASE, "--old-captures", "delete"], cli)
    assert set(cli.objects) == {CLEAN, "captures/notes.txt"}
    assert cli.named("s3", "cp") == []


def test_original_stays_when_the_copy_did_not_arrive():
    cli = with_old_files()
    cli.lose = (OLD.replace(".jsonl", ".m1.jsonl"),)
    with pytest.raises(aws_mod.AwsError, match="run this again"):
        run_deploy(BASE, cli)
    assert OLD in cli.objects and OLD_CONN not in cli.objects


def test_damaged_file_is_left_and_named(capsys):
    cli = with_old_files()
    cli.objects[OLD] = b"not gzip"
    run_deploy(BASE, cli)
    assert OLD in cli.objects
    assert OLD in capsys.readouterr().out

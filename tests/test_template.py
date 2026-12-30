"""Static checks of cloudformation/honeypot.yaml (and cfn-lint when installed)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE = os.path.join(ROOT, "cloudformation", "honeypot.yaml")
FLOW_FORMAT = ("${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} "
               "${dstport} ${protocol} ${packets} ${bytes} ${start} ${end} ${action} "
               "${log-status} ${vpc-id} ${subnet-id} ${instance-id} ${tcp-flags} ${type} "
               "${pkt-srcaddr} ${pkt-dstaddr} ${region} ${flow-direction} ${traffic-path}")


class CfnLoader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    name = "Fn::" + suffix if suffix not in ("Ref", "Condition") else suffix
    if isinstance(node, yaml.ScalarNode):
        val = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        val = loader.construct_sequence(node, deep=True)
    else:
        val = loader.construct_mapping(node, deep=True)
    return {name: val}


CfnLoader.add_multi_constructor("!", _tag)


@pytest.fixture(scope="module")
def tpl():
    with open(TEMPLATE, encoding="utf-8") as fh:
        return yaml.load(fh, Loader=CfnLoader)


def res(tpl, name):
    return tpl["Resources"][name]["Properties"]


def test_security_group_in_80_443_out_s3_only(tpl):
    sg = res(tpl, "HoneypotSecurityGroup")
    assert sorted((r["FromPort"], r["ToPort"], r["CidrIp"]) for r in sg["SecurityGroupIngress"]) == \
        [(80, 80, "0.0.0.0/0"), (443, 443, "0.0.0.0/0")]
    assert len(sg["SecurityGroupEgress"]) == 1
    out = sg["SecurityGroupEgress"][0]
    assert (out["IpProtocol"], out["FromPort"], out["ToPort"]) == ("tcp", 443, 443)
    assert out["DestinationPrefixListId"] == {"Ref": "S3PrefixListId"}
    assert "CidrIp" not in out


def test_no_ssh_no_key_pair_no_ssm(tpl):
    text = pathlib.Path(TEMPLATE).read_text(encoding="utf-8")
    assert "KeyName" not in text and "AmazonSSMManagedInstanceCore" not in text
    assert ": 22," not in text and "FromPort: 22" not in text


def test_s3_gateway_endpoint_limited_to_own_bucket(tpl):
    ep = res(tpl, "S3Endpoint")
    assert ep["VpcEndpointType"] == "Gateway"
    objects, listing = ep["PolicyDocument"]["Statement"]
    for stmt in (objects, listing):
        assert stmt["Effect"] == "Allow"
        assert stmt["Condition"] == {"StringEquals": {"aws:PrincipalAccount": {"Ref": "AWS::AccountId"}}}
    assert objects["Resource"]["Fn::Sub"].endswith("${BucketNamePrefix}-${AWS::AccountId}-${AWS::Region}/*")
    assert listing["Resource"]["Fn::Sub"].endswith("${BucketNamePrefix}-${AWS::AccountId}-${AWS::Region}")


def test_endpoint_policy_actions(tpl):
    stmts = res(tpl, "S3Endpoint")["PolicyDocument"]["Statement"]
    acts = []
    for st in stmts:
        acts += st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
    assert sorted(acts) == ["s3:DeleteObject", "s3:GetObject", "s3:ListBucket", "s3:PutObject"]
    listing = next(st for st in stmts if st["Action"] == "s3:ListBucket")
    assert "/" not in listing["Resource"]["Fn::Sub"].split(":::")[1]


def test_flow_logs_exact_format(tpl):
    fl = res(tpl, "VpcFlowLog")
    assert fl["LogFormat"] == FLOW_FORMAT
    assert fl["TrafficType"] == "ALL" and fl["ResourceType"] == "VPC"
    assert fl["MaxAggregationInterval"] == 600
    assert fl["LogDestinationType"] == "s3"
    assert fl["LogDestination"] == {"Fn::GetAtt": "LogBucket.Arn"}
    assert fl["DestinationOptions"] == {"FileFormat": "plain-text", "HiveCompatiblePartitions": False,
                                        "PerHourPartition": False}


def test_launch_template_hardening(tpl):
    lt = res(tpl, "LaunchTemplate")["LaunchTemplateData"]
    assert lt["MetadataOptions"]["HttpTokens"] == "required"
    assert lt["MetadataOptions"]["HttpPutResponseHopLimit"] == 1
    assert lt["CreditSpecification"] == {"CpuCredits": "standard"}
    (ebs,) = lt["BlockDeviceMappings"]
    assert ebs["Ebs"]["Encrypted"] is True
    (nic,) = lt["NetworkInterfaces"]
    assert nic["AssociatePublicIpAddress"] is True
    assert nic["Groups"] == [{"Ref": "HoneypotSecurityGroup"}]


def test_instance_replaced_on_every_launch_template_change(tpl):
    inst = res(tpl, "Instance")
    assert inst["LaunchTemplate"]["Version"] == {"Fn::GetAtt": "LaunchTemplate.LatestVersionNumber"}
    assert set(inst) == {"LaunchTemplate"}


def test_user_data_carries_no_secret(tpl):
    ud = json.dumps(res(tpl, "LaunchTemplate")["LaunchTemplateData"]["UserData"])
    assert "argon2" not in ud and "password" not in ud.lower()
    assert "sha256sum -c" in ud  # bundle integrity is checked
    assert "CRED_KEY" in ud and "amazon-ssm-agent" in ud


def _statements(role):
    for pol in role["Policies"]:
        for st in pol["PolicyDocument"]["Statement"]:
            if "Fn::If" in st:
                yield st["Fn::If"][1]
            else:
                yield st


def test_instance_role_is_narrow(tpl):
    role = res(tpl, "InstanceRole")
    actions = set()
    for st in _statements(role):
        acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        actions.update(acts)
        assert st["Effect"] == "Allow"
        assert st["Condition"]["StringEquals"] == {"aws:SourceVpce": {"Ref": "S3Endpoint"}}
        for r in st["Resource"]:
            assert "*" not in r["Fn::Sub"].split("${AWS::Region}")[1].split("/")[0]
    assert actions == {"s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:ListBucket"}
    put = next(s for s in _statements(role) if s.get("Sid") == "WriteLogsAndCaptures")
    prefixes = sorted(r["Fn::Sub"].split("${AWS::Region}/")[1] for r in put["Resource"])
    assert prefixes == ["captures/*", "cygne-app-logs/AWSLogs/*", "outbox/central/*", "status/*"]


def _prefixes(st):
    return sorted(r["Fn::Sub"].split("${AWS::Region}")[1].lstrip("/") for r in st["Resource"])


def test_instance_role_intel_and_restore_statements(tpl):
    stmts = {s["Sid"]: s for s in _statements(res(tpl, "InstanceRole"))}
    assert set(stmts) == {"WriteLogsAndCaptures", "WriteIntelKeyAndPending", "RemoveIntelKey",
                          "ReadIntelGeoAndHistory", "ListHistory", "ReadOwnReleaseAndCredential"}
    vpce = {"aws:SourceVpce": {"Ref": "S3Endpoint"}}
    for st in stmts.values():
        assert st["Condition"]["StringEquals"] == vpce
    assert stmts["WriteIntelKeyAndPending"]["Action"] == "s3:PutObject"
    assert _prefixes(stmts["WriteIntelKeyAndPending"]) == ["intel/config/*", "intel/pending/*"]
    assert stmts["RemoveIntelKey"]["Action"] == "s3:DeleteObject"
    assert _prefixes(stmts["RemoveIntelKey"]) == ["intel/config/*"]
    assert stmts["ReadIntelGeoAndHistory"]["Action"] == "s3:GetObject"
    assert _prefixes(stmts["ReadIntelGeoAndHistory"]) == \
        ["captures/*", "geo/*", "intel/results/*", "intel/status.json", "selftest/control.json"]
    listing = stmts["ListHistory"]
    assert listing["Action"] == "s3:ListBucket" and _prefixes(listing) == [""]
    assert listing["Condition"] == {"StringEquals": vpce, "StringLike": {"s3:prefix": "captures/*"}}


def test_intel_resources_conditional(tpl):
    p = tpl["Parameters"]
    for name in ("GeoCityDbKey", "GeoAsnDbKey", "IntelCodeKey"):
        assert p[name]["Type"] == "String" and p[name]["Default"] == ""
        assert p[name]["AllowedPattern"] == "^$|^[A-Za-z0-9/_.-]{1,200}$"
    assert (p["AbuseIpdbDailyBudget"]["Default"], p["AbuseIpdbDailyBudget"]["MinValue"],
            p["AbuseIpdbDailyBudget"]["MaxValue"]) == (900, 1, 1000)
    assert tpl["Conditions"]["HasIntel"] == {"Fn::Not": [{"Fn::Equals": [{"Ref": "IntelCodeKey"}, ""]}]}
    names = ("IntelLogGroup", "IntelRole", "IntelFunction", "IntelSchedule",
             "IntelSchedulePermission", "IntelS3Permission")
    for name in names:
        assert tpl["Resources"][name]["Condition"] == "HasIntel", name
    fn = res(tpl, "IntelFunction")
    assert (fn["Runtime"], fn["Handler"], fn["MemorySize"], fn["Timeout"]) == \
        ("python3.12", "abuseipdb_intel.handler", 128, 120)
    assert fn["Code"]["S3Key"] == {"Ref": "IntelCodeKey"}
    assert "VpcConfig" not in fn
    assert set(fn["Environment"]["Variables"]) == {"BUCKET", "DAILY_BUDGET"}
    assert res(tpl, "IntelSchedule")["ScheduleExpression"] == "rate(5 minutes)"
    assert res(tpl, "IntelLogGroup")["RetentionInDays"] == 14
    role = {s["Sid"]: s for s in _statements(res(tpl, "IntelRole"))}
    assert _prefixes(role["ReadKeyAndPending"]) == ["intel/config/*", "intel/pending/*"]
    assert role["ListPending"]["Condition"] == {"StringLike": {"s3:prefix": "intel/pending/*"}}
    assert role["DeletePending"]["Action"] == "s3:DeleteObject"
    assert sorted(role["CacheResultsAndStatus"]["Action"]) == ["s3:GetObject", "s3:PutObject"]
    notif = res(tpl, "LogBucket")["NotificationConfiguration"]["Fn::If"]
    assert notif[0] == "HasNotifications"
    central, intel = notif[1]["LambdaConfigurations"]
    assert central["Fn::If"][0] == "WantsCentral" and intel["Fn::If"][0] == "HasIntel"
    assert intel["Fn::If"][1]["Filter"]["S3Key"]["Rules"] == [{"Name": "prefix", "Value": "intel/config/"}]
    tags = {t["Key"]: t["Value"] for t in res(tpl, "LogBucket")["Tags"]}
    assert tags["IntelPermission"] == {"Fn::If": ["HasIntel", {"Ref": "IntelS3Permission"}, "none"]}
    rules = {r.get("Id"): r for r in res(tpl, "LogBucket")["LifecycleConfiguration"]["Rules"]}
    assert rules["intel-pending"]["Prefix"] == "intel/pending/" and rules["intel-pending"]["ExpirationInDays"] == 7
    ud = json.dumps(res(tpl, "LaunchTemplate")["LaunchTemplateData"]["UserData"])
    for var in ("GEO_CITY_KEY='${GeoCityDbKey}'", "GEO_ASN_KEY='${GeoAsnDbKey}'",
                "INTEL_ENABLED='${IntelEnabled}'"):
        assert var in ud


def test_intel_config_bucket_denies(tpl):
    stmts = {s.get("Sid"): s for s in res(tpl, "LogBucketPolicy")["PolicyDocument"]["Statement"]
             if isinstance(s, dict) and "Sid" in s}
    read = stmts["IntelKeyReadByFunctionOnly"]
    assert (read["Effect"], read["Action"]) == ("Deny", "s3:GetObject")
    assert read["Resource"] == {"Fn::Sub": "${LogBucket.Arn}/intel/config/*"}
    assert read["Condition"] == {"StringNotEquals": {"aws:PrincipalArn": {
        "Fn::If": ["HasIntel", {"Fn::GetAtt": "IntelRole.Arn"}, "none"]}}}
    write = stmts["IntelKeyWrittenByInstanceOnly"]
    assert (write["Effect"], write["Action"]) == ("Deny", "s3:PutObject")
    assert write["Resource"] == {"Fn::Sub": "${LogBucket.Arn}/intel/config/*"}
    assert write["Condition"] == {"StringNotEquals": {"aws:PrincipalArn": {"Fn::GetAtt": "InstanceRole.Arn"}}}


def test_bucket_private_encrypted_owner_enforced(tpl):
    b = res(tpl, "LogBucket")
    assert all(b["PublicAccessBlockConfiguration"].values())
    assert b["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]["ServerSideEncryptionByDefault"] == \
        {"SSEAlgorithm": "AES256"}
    assert b["OwnershipControls"]["Rules"] == [{"ObjectOwnership": "BucketOwnerEnforced"}]
    assert tpl["Resources"]["LogBucket"]["DeletionPolicy"] == "Retain"
    stmts = res(tpl, "LogBucketPolicy")["PolicyDocument"]["Statement"]
    sids = {s.get("Sid") for s in stmts if "Sid" in s}
    assert {"DenyInsecureTransport", "OperatorCredentialInstanceOnly", "AWSLogDeliveryWrite"} <= sids


def test_forwarder_grant_matches_the_format(tpl):
    role = res(tpl, "CentralForwarderRole")
    stmts = {s["Sid"]: s for s in _statements(role)}
    put = stmts["WriteCentralAppLogs"]
    assert put["Action"] == "s3:PutObject"
    assert put["Resource"]["Fn::Sub"].endswith("${CentralBucketName}/cygne-app-logs/AWSLogs/*")
    kms = stmts["CentralKeyViaS3"]
    assert kms["Action"] == "kms:GenerateDataKey" and kms["Resource"] == {"Ref": "CentralKmsKeyArn"}
    assert tpl["Outputs"]["CentralWriterRoleArn"]["Value"] == {"Fn::GetAtt": "CentralForwarderRole.Arn"}


def test_central_off_by_default(tpl):
    assert tpl["Parameters"]["LogDestination"]["Default"] == "regional"
    for name in ("CentralForwarder", "CentralForwarderRole", "CentralForwarderPermission"):
        assert tpl["Resources"][name]["Condition"] == "WantsCentral"


def test_no_account_ids_or_secrets_in_template():
    text = pathlib.Path(TEMPLATE).read_text(encoding="utf-8")
    assert not re.search(r"(?<![\w$])\d{12}(?!\w)", text)
    assert "AKIA" not in text


@pytest.mark.skipif(not (shutil.which("cfn-lint") or os.environ.get("CFN_LINT")),
                    reason="cfn-lint not installed")
def test_cfn_lint():
    exe = os.environ.get("CFN_LINT") or shutil.which("cfn-lint")
    proc = subprocess.run([exe, "--regions", "us-east-1", "eu-north-1", "ap-south-1",
                           "--", TEMPLATE], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def refs(node):
    """Every resource, parameter or condition a piece of the template names."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("Ref", "Condition") and isinstance(v, str):
                yield v
            elif k == "Fn::GetAtt":
                yield (v if isinstance(v, str) else v[0]).split(".")[0]
            elif k == "Fn::If":
                yield v[0]
                yield from refs(v[1:])
            elif k == "Fn::Sub":
                text = v if isinstance(v, str) else v[0]
                yield from (x.split(".")[0] for x in re.findall(r"\$\{([A-Za-z0-9.]+)\}", text))
            else:
                yield from refs(v)
    elif isinstance(node, list):
        for v in node:
            yield from refs(v)


def test_reporting_off_creates_nothing(tpl):
    p = tpl["Parameters"]["Reporting"]
    assert p["Default"] == "off" and p["AllowedValues"] == ["off", "dry-run"]  # strings, not YAML booleans
    parts = tpl["Conditions"]["HasReporting"]["Fn::And"]
    assert {"Fn::Not": [{"Fn::Equals": [{"Ref": "Reporting"}, "off"]}]} in parts
    mine = {n for n, r in tpl["Resources"].items() if n.startswith("Report") or "ReportCodeKey" in set(refs(r))}
    assert mine == {"ReportLogGroup", "ReportRole", "ReportFunction", "ReportSchedule", "ReportSchedulePermission"}
    for name in mine:
        assert tpl["Resources"][name]["Condition"] == "HasReporting", name
    # and nothing that always exists depends on them
    for name, r in tpl["Resources"].items():
        if name not in mine:
            assert not mine & set(refs(r)), name


def test_report_function_can_only_write_previews(tpl):
    fn = res(tpl, "ReportFunction")
    names = " ".join(fn["Environment"]["Variables"]).upper()
    assert "URL" not in names and "KEY" not in names and "PLATFORM" not in names and "VpcConfig" not in fn
    stmts = {s["Sid"]: s for s in _statements(res(tpl, "ReportRole"))}
    assert set(stmts) == {"Logs", "ReadCaptures", "ListCaptures", "WritePreview"}
    assert _prefixes(stmts["ReadCaptures"]) == ["captures/*", "reports/state.json", "status/*"]
    assert _prefixes(stmts["WritePreview"]) == ["reports/*"]


def test_selftest_function(tpl):
    for name in ("SelfTestLogGroup", "SelfTestRole", "SelfTestFunction", "SelfTestSchedule",
                 "SelfTestSchedulePermission"):
        assert tpl["Resources"][name]["Condition"] == "HasSelfTest", name
    fn = res(tpl, "SelfTestFunction")
    assert "VpcConfig" not in fn  # its requests come from the internet
    assert fn["Environment"]["Variables"]["TARGET"] == {"Fn::GetAtt": "Instance.PublicIp"}
    assert res(tpl, "SelfTestSchedule")["ScheduleExpression"] == "rate(1 hour)"
    stmts = {s["Sid"]: s for s in _statements(res(tpl, "SelfTestRole"))}
    assert _prefixes(stmts["WriteOwnState"]) == ["selftest/*"]


def test_every_reference_exists(tpl):
    known = set(tpl["Resources"]) | set(tpl["Parameters"]) | set(tpl["Conditions"]) | {"Bucket", "IntelEnabled"}
    for section in ("Conditions", "Resources", "Outputs"):
        for r in refs(tpl[section]):
            assert r in known or r.startswith("AWS"), r


def test_cheapest_instance_by_default(tpl):
    p = tpl["Parameters"]
    assert p["InstanceType"]["Default"] == "t4g.micro" and p["ImageId"]["Default"].endswith("arm64")
    assert p["SiteName"]["Default"] == ""

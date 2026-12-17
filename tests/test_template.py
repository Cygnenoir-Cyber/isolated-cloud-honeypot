"""Static checks of cloudformation/honeypot.yaml (and cfn-lint when installed)."""

from __future__ import annotations

import json
import os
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
    text = open(TEMPLATE, encoding="utf-8").read()
    assert "KeyName" not in text and "AmazonSSMManagedInstanceCore" not in text
    assert ": 22," not in text and "FromPort: 22" not in text


def test_s3_gateway_endpoint_limited_to_own_bucket(tpl):
    ep = res(tpl, "S3Endpoint")
    assert ep["VpcEndpointType"] == "Gateway"
    (stmt,) = ep["PolicyDocument"]["Statement"]
    assert stmt["Effect"] == "Allow" and sorted(stmt["Action"]) == ["s3:GetObject", "s3:PutObject"]
    assert "${BucketNamePrefix}-${AWS::AccountId}-${AWS::Region}/*" in stmt["Resource"]["Fn::Sub"]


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
        assert st["Condition"] == {"StringEquals": {"aws:SourceVpce": {"Ref": "S3Endpoint"}}}
        for r in st["Resource"]:
            assert "*" not in r["Fn::Sub"].split("${AWS::Region}")[1].split("/")[0]
    assert actions == {"s3:PutObject", "s3:GetObject"}
    put = next(s for s in _statements(role) if s["Action"] == "s3:PutObject")
    prefixes = sorted(r["Fn::Sub"].split("${AWS::Region}/")[1] for r in put["Resource"])
    assert prefixes == ["captures/*", "cygne-app-logs/AWSLogs/*", "outbox/central/*"]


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
    text = open(TEMPLATE, encoding="utf-8").read()
    assert not re.search(r"(?<![\w$])\d{12}(?!\w)", text)
    assert "AKIA" not in text


@pytest.mark.skipif(not (shutil.which("cfn-lint") or os.environ.get("CFN_LINT")),
                    reason="cfn-lint not installed")
def test_cfn_lint():
    exe = os.environ.get("CFN_LINT") or shutil.which("cfn-lint")
    proc = subprocess.run([exe, "--regions", "us-east-1", "eu-north-1", "ap-south-1",
                           "--", TEMPLATE], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr

#!/usr/bin/env bash
# Deploy or update the isolated cloud honeypot with your own AWS credentials.
#
#   scripts/deploy.sh --stack honeypot --region eu-north-1 [options]
#
# First run: creates the stack without an instance (VPC, bucket, flow logs),
# makes the operator credential, uploads the release bundle and the
# credential to the new bucket, then updates the stack so the instance boots.
# Later runs: build the bundle again (same bytes, same key if nothing
# changed) and update the stack. Any change to the release, credential or
# configuration replaces the instance.
#
# Options (all optional except --stack and --region; omitted values keep the
# stack's current value):
#   --profile NAME              AWS CLI profile
#   --log-destination D         regional | central | both
#   --central-bucket NAME       central CloudTrail bucket (another account)
#   --central-region REGION     region of that bucket and its trail
#   --central-account ID        12-digit account id of that trail
#   --central-kms-key ARN       default encryption key of that bucket (if SSE-KMS)
#   --instance-type TYPE        t2.micro t3.micro t3.small t4g.micro t4g.small
#   --site-name NAME            fictional product name on the public UI
#   --target ID                 cygne.access/1 target (default honeypot)
#   --env NAME                  cygne.access/1 env (default prod)
#   --bucket-prefix PREFIX      regional bucket is PREFIX-ACCOUNT-REGION
#   --retention-days N          days to keep logs in the regional bucket
#   --log-readers ARN[,ARN]     principals allowed to read the regional logs
#   --rotate-password           new operator credential (replaces the instance)
#   --password-file PATH        write a new password there (0600) instead of the terminal
#   --replace                   replace the instance with no other change
#   --no-instance               create or update the infrastructure only
#   --wheels-dir DIR            use pre-downloaded wheels (<dir>/<arch>/*.whl)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMPLATE="$ROOT/cloudformation/honeypot.yaml"
PY="${PYTHON:-}"
if [[ -z "$PY" ]]; then
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys' >/dev/null 2>&1; then PY=python3; else PY=python; fi
fi

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required"; }

STACK="" REGION="" PROFILE="" ROTATE=0 REPLACE=0 NO_INSTANCE=0 PASSWORD_FILE="" WHEELS_DIR=""
declare -a OVERRIDES=()
INSTANCE_TYPE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stack) STACK="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --log-destination) OVERRIDES+=("LogDestination=$2"); shift 2 ;;
    --central-bucket) OVERRIDES+=("CentralBucketName=$2"); shift 2 ;;
    --central-region) OVERRIDES+=("CentralBucketRegion=$2"); shift 2 ;;
    --central-account) OVERRIDES+=("CentralAccountId=$2"); shift 2 ;;
    --central-kms-key) OVERRIDES+=("CentralKmsKeyArn=$2"); shift 2 ;;
    --instance-type) INSTANCE_TYPE="$2"; OVERRIDES+=("InstanceType=$2"); shift 2 ;;
    --site-name) OVERRIDES+=("SiteName=$2"); shift 2 ;;
    --target) OVERRIDES+=("AppTarget=$2"); shift 2 ;;
    --env) OVERRIDES+=("AppEnv=$2"); shift 2 ;;
    --bucket-prefix) OVERRIDES+=("BucketNamePrefix=$2"); shift 2 ;;
    --retention-days) OVERRIDES+=("LogRetentionDays=$2"); shift 2 ;;
    --log-readers) OVERRIDES+=("LogReaderPrincipalArns=$2"); shift 2 ;;
    --rotate-password) ROTATE=1; shift ;;
    --password-file) PASSWORD_FILE="$2"; shift 2 ;;
    --replace) REPLACE=1; shift ;;
    --no-instance) NO_INSTANCE=1; shift ;;
    --wheels-dir) WHEELS_DIR="$2"; shift 2 ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done
[[ -n "$STACK" && -n "$REGION" ]] || die "--stack and --region are required"
[[ "$STACK" =~ ^[A-Za-z][A-Za-z0-9-]{0,99}$ ]] || die "bad stack name"
[[ "$REGION" =~ ^[a-z]{2}(-gov)?-[a-z]+-[0-9]$ ]] || die "bad region"

need aws
"$PY" -c 'import argon2' 2>/dev/null || die "python argon2-cffi is required: $PY -m pip install argon2-cffi"

AWS=(aws --region "$REGION")
[[ -n "$PROFILE" ]] && AWS+=(--profile "$PROFILE")

if [[ "$INSTANCE_TYPE" == t4g.* ]]; then
  OVERRIDES+=("ImageId=/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")
elif [[ -n "$INSTANCE_TYPE" ]]; then
  OVERRIDES+=("ImageId=/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
fi

echo "== account and region"
ACCOUNT=$("${AWS[@]}" sts get-caller-identity --query Account --output text)
echo "   account $ACCOUNT, region $REGION, stack $STACK"

PREFIX_LIST=$("${AWS[@]}" ec2 describe-managed-prefix-lists \
  --filters "Name=prefix-list-name,Values=com.amazonaws.$REGION.s3" \
  --query 'PrefixLists[0].PrefixListId' --output text)
[[ "$PREFIX_LIST" == pl-* ]] || die "could not find the S3 prefix list in $REGION"

stack_param() {
  "${AWS[@]}" cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue" --output text 2>/dev/null || true
}
stack_output() {
  "${AWS[@]}" cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
cfn_deploy() {
  "${AWS[@]}" cloudformation deploy --stack-name "$STACK" --template-file "$TEMPLATE" \
    --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
    --parameter-overrides "S3PrefixListId=$PREFIX_LIST" ${OVERRIDES[@]+"${OVERRIDES[@]}"} "$@"
}

EXISTS=0
"${AWS[@]}" cloudformation describe-stacks --stack-name "$STACK" >/dev/null 2>&1 && EXISTS=1

if [[ $EXISTS -eq 0 ]]; then
  echo "== creating the stack without an instance (bucket, VPC, flow logs)"
  cfn_deploy
fi
BUCKET=$(stack_output BucketName)
[[ -n "$BUCKET" && "$BUCKET" != "None" ]] || die "stack has no BucketName output"
echo "   bucket $BUCKET"

if [[ $NO_INSTANCE -eq 1 ]]; then
  echo "== updating infrastructure only"
  cfn_deploy "ReleaseKey=" "ReleaseSha256=" "CredentialKey="
  exit 0
fi

echo "== building the release bundle"
BUILD_ARGS=()
[[ -n "$WHEELS_DIR" ]] && BUILD_ARGS+=(--wheels-dir "$WHEELS_DIR")
BUNDLE_JSON=$("$PY" "$ROOT/scripts/build_bundle.py" ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"})
BUNDLE_PATH=$("$PY" -c 'import json,sys; print(json.loads(sys.argv[1])["path"])' "$BUNDLE_JSON")
RELEASE_SHA=$("$PY" -c 'import json,sys; print(json.loads(sys.argv[1])["sha256"])' "$BUNDLE_JSON")
RELEASE_KEY="releases/$RELEASE_SHA.tar.gz"
if "${AWS[@]}" s3api head-object --bucket "$BUCKET" --key "$RELEASE_KEY" >/dev/null 2>&1; then
  echo "   release already uploaded: $RELEASE_KEY"
else
  "${AWS[@]}" s3api put-object --bucket "$BUCKET" --key "$RELEASE_KEY" --body "$BUNDLE_PATH" \
    --content-type application/gzip >/dev/null
  echo "   uploaded $RELEASE_KEY"
fi

CRED_KEY=$(stack_param CredentialKey)
if [[ $ROTATE -eq 1 || -z "$CRED_KEY" || "$CRED_KEY" == "None" ]]; then
  echo "== new operator credential"
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  ARGS=(--out "$TMP/credential.json")
  [[ -n "$PASSWORD_FILE" ]] && ARGS+=(--password-file "$PASSWORD_FILE")
  "$PY" "$ROOT/scripts/make_credential.py" "${ARGS[@]}"
  CRED_KEY="operator/credential-$(date -u +%Y%m%dT%H%M%SZ)-$("$PY" -c 'import secrets; print(secrets.token_hex(6))').json"
  "${AWS[@]}" s3api put-object --bucket "$BUCKET" --key "$CRED_KEY" --body "$TMP/credential.json" \
    --content-type application/json >/dev/null
  rm -f "$TMP/credential.json"
  echo "   uploaded $CRED_KEY (username and argon2id hash only)"
fi

EXTRA=("ReleaseKey=$RELEASE_KEY" "ReleaseSha256=$RELEASE_SHA" "CredentialKey=$CRED_KEY")
[[ $REPLACE -eq 1 ]] && EXTRA+=("ReplacementToken=$(date -u +%Y%m%d%H%M%S)")

echo "== deploying (a changed release, credential or setting replaces the instance)"
cfn_deploy "${EXTRA[@]}"

echo "== outputs"
"${AWS[@]}" cloudformation describe-stacks --stack-name "$STACK" \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output text
echo
echo "The instance needs a few minutes to boot. Then open the OperatorConsoleUrl"
echo "above (self-signed certificate) and sign in with the operator credential."

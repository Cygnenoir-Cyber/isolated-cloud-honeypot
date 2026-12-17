#!/usr/bin/env bash
# Delete the honeypot stack. The regional bucket is retained (DeletionPolicy
# Retain) so flow logs, access logs and captures survive; delete it yourself
# once you no longer need them.
#
#   scripts/destroy.sh --stack honeypot --region eu-north-1 [--profile NAME]
set -euo pipefail
STACK="" REGION="" PROFILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --stack) STACK="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 1 ;;
  esac
done
[[ -n "$STACK" && -n "$REGION" ]] || { echo "--stack and --region are required" >&2; exit 1; }
AWS=(aws --region "$REGION")
[[ -n "$PROFILE" ]] && AWS+=(--profile "$PROFILE")
BUCKET=$("${AWS[@]}" cloudformation describe-stacks --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='BucketName'].OutputValue" --output text)
read -r -p "Delete stack $STACK in $REGION (bucket $BUCKET is kept)? Type the stack name: " answer
[[ "$answer" == "$STACK" ]] || { echo "aborted"; exit 1; }
"${AWS[@]}" cloudformation delete-stack --stack-name "$STACK"
"${AWS[@]}" cloudformation wait stack-delete-complete --stack-name "$STACK"
echo "Stack deleted. Bucket $BUCKET was kept. To remove it later:"
echo "  aws s3 rm s3://$BUCKET --recursive --region $REGION && aws s3api delete-bucket --bucket $BUCKET --region $REGION"

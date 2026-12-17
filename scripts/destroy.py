#!/usr/bin/env python3
"""Delete the honeypot stack.

    python scripts/destroy.py --stack honeypot --region eu-north-1 [--profile NAME]

The regional bucket is retained (DeletionPolicy Retain) so flow logs, access
logs and captures survive; delete it yourself once you no longer need them.
You are asked to type the stack name to confirm.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Callable, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _aws import Aws, AwsError, check_stack_name  # noqa: E402


def destroy(stack: str, aws: Aws, ask: Callable[[str], str] = input) -> bool:
    check_stack_name(stack)
    aws.check_cli_v2()
    account = aws.account()
    if not aws.stack_exists(stack):
        raise AwsError(f"no stack {stack} in {aws.region}")
    bucket = aws.stack_output(stack, "BucketName")
    answer = ask(f"Delete stack {stack} in account {account}, {aws.region} (bucket {bucket} is kept)? "
                 "Type the stack name: ")
    if answer.strip() != stack:
        print("aborted")
        return False
    aws.stream("cloudformation", "delete-stack", "--stack-name", stack)
    aws.stream("cloudformation", "wait", "stack-delete-complete", "--stack-name", stack)
    profile = f" --profile {aws.profile}" if aws.profile else ""
    print(f"Stack deleted. Bucket {bucket} was kept. To remove it later:")
    print(f"  aws s3 rm s3://{bucket} --recursive --region {aws.region}{profile}")
    print(f"  aws s3api delete-bucket --bucket {bucket} --region {aws.region}{profile}")
    return True


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="destroy.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stack", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--profile", help="AWS CLI profile (default: AWS_PROFILE, then the default profile)")
    args = ap.parse_args(argv)
    try:
        return 0 if destroy(args.stack, Aws(args.region, args.profile)) else 1
    except AwsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("aborted", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

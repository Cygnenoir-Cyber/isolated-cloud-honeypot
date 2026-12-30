#!/usr/bin/env python3
"""Mask (or delete) capture files written before credentials were masked.

    python scripts/clean_captures.py --stack honeypot --region eu-north-1 [--profile NAME] [--delete]

Older releases stored passwords from login attempts as they arrived. Each
capture file that is not marked clean is downloaded to a temporary folder,
masked with a throwaway key, uploaded under a new name (.m1.jsonl.gz) and
only then deleted. With --delete the old files are deleted without a copy.
deploy.py runs this after every update; when nothing is old it does nothing.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import secrets
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ROOT, os.path.dirname(os.path.abspath(__file__))):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from _aws import Aws, AwsError, check_stack_name  # noqa: E402
from honeypot.masking import Masker  # noqa: E402
from honeypot.restore import KEY_RE, MASKED_SUFFIX, _row_from_export, masked_key  # noqa: E402
from honeypot.store import export_lines  # noqa: E402

PREFIX = "captures/"
BATCH = 1000


def list_keys(aws: Aws, bucket: str) -> List[str]:
    text = aws.text("s3api", "list-objects-v2", "--bucket", bucket, "--prefix", PREFIX,
                    "--query", "Contents[].Key")
    return [k for k in text.split() if KEY_RE.match(k)]  # our own names hold no spaces


def mask_file(body: bytes, kind: str, masker: Masker) -> Tuple[bytes, int]:
    """(the masked file, lines dropped because they could not be read)."""
    if kind != "requests":  # connections hold no request, only a TLS hello
        return body, 0
    rows: List[Dict[str, Any]] = []
    bad = 0
    for line in gzip.decompress(body).decode("utf-8").split("\n"):
        if not line.strip():
            continue
        try:
            rows.append(masker.row(_row_from_export(json.loads(line))))
        except (ValueError, TypeError, AttributeError):
            bad += 1
    text = "".join(x + "\n" for x in export_lines(rows, kind))
    return gzip.compress(text.encode("utf-8"), mtime=0), bad


def delete_keys(aws: Aws, bucket: str, keys: List[str], tmp: str) -> None:
    path = os.path.join(tmp, "delete.json")
    for i in range(0, len(keys), BATCH):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"Objects": [{"Key": k} for k in keys[i:i + BATCH]], "Quiet": True}, fh)
        errors = aws.text("s3api", "delete-objects", "--bucket", bucket, "--delete", "file://" + path,
                          "--query", "Errors[].Key")
        if errors:
            raise AwsError("could not delete " + errors.split()[0] + " and maybe others")


def clean(aws: Aws, bucket: str, delete: bool = False, say=print) -> int:
    """Returns how many old files were replaced or deleted."""
    present = list_keys(aws, bucket)
    old = [k for k in present if not k.endswith(MASKED_SUFFIX)]
    if not old:
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        if delete:
            delete_keys(aws, bucket, old, tmp)
            say(f"   deleted {len(old)} capture files that may hold clear passwords")
            return len(old)
        src, dst = os.path.join(tmp, "in"), os.path.join(tmp, "out")
        os.makedirs(dst)
        aws.stream("s3", "cp", f"s3://{bucket}/{PREFIX}", src, "--recursive", "--only-show-errors",
                   "--exclude", "*", "--include", "*.jsonl.gz", "--exclude", "*" + MASKED_SUFFIX)
        masker, ready, dropped, unreadable = Masker(secrets.token_bytes(32)), [], 0, []
        for key in old:
            path = os.path.join(src, *key[len(PREFIX):].split("/"))
            try:
                with open(path, "rb") as fh:
                    body, bad = mask_file(fh.read(), KEY_RE.match(key).group(4), masker)
            except (OSError, EOFError, ValueError):
                unreadable.append(key)
                continue
            dropped += bad
            out = os.path.join(dst, *masked_key(key)[len(PREFIX):].split("/"))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as fh:
                fh.write(body)
            ready.append(key)
        if ready:
            aws.stream("s3", "cp", dst, f"s3://{bucket}/{PREFIX}", "--recursive", "--only-show-errors",
                       "--content-type", "application/gzip")
            # An original goes only once its masked copy is seen in the bucket.
            there = set(list_keys(aws, bucket))
            done = [k for k in ready if masked_key(k) in there]
            delete_keys(aws, bucket, done, tmp)
            if len(done) != len(ready):
                raise AwsError(f"{len(ready) - len(done)} masked files did not arrive; run this again")
    say(f"   masked {len(ready)} old capture files" + (f", {dropped} unreadable lines dropped" if dropped else ""))
    if unreadable:
        say(f"   {len(unreadable)} files could not be read and were left, for example {unreadable[0]}; "
            "remove them with --delete")
    return len(ready)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="clean_captures.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stack", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--profile")
    ap.add_argument("--delete", action="store_true", help="delete old files instead of masking them")
    args = ap.parse_args(argv)
    try:
        check_stack_name(args.stack)
        aws = Aws(args.region, args.profile)
        aws.check_cli_v2()
        aws.account()
        bucket = aws.stack_output(args.stack, "BucketName")
        if not bucket:
            raise AwsError("stack has no BucketName output")
        if not clean(aws, bucket, args.delete):
            print("   no old capture files")
    except AwsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The few boto3 S3 calls the functions use, over a folder (LocalBucket)."""

from __future__ import annotations

import datetime
import io
import os
from typing import ClassVar

from honeypot.server import LocalBucket


class Missing(Exception):
    response: ClassVar = {"Error": {"Code": "NoSuchKey"}}


class FakeS3:
    def __init__(self, root):
        self.bucket = LocalBucket(str(root))
        self.puts = []

    def get_object(self, Bucket, Key):
        got = self.bucket.get(Key)
        if got is None:
            raise Missing(Key)
        ts = os.stat(self.bucket._path(Key)).st_mtime
        return {"Body": io.BytesIO(got[0]), "LastModified": datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)}

    def put_object(self, Bucket, Key, Body, **kw):
        self.puts.append(Key)
        self.bucket.put(Key, Body)

    def list_objects_v2(self, Bucket, Prefix, StartAfter="", ContinuationToken="", MaxKeys=1000):
        keys = self.bucket.list(Prefix, start_after=ContinuationToken or StartAfter)
        out = {"Contents": [{"Key": k} for k in keys[:MaxKeys]]}
        if len(keys) > MaxKeys:
            out["NextContinuationToken"] = keys[MaxKeys - 1]
        return out

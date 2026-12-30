from __future__ import annotations

import hashlib

import pytest

from honeypot import s3


def test_aws_documented_put_object_example():
    """The PUT Object example from the S3 SigV4 documentation."""
    body = b"Welcome to Amazon S3."
    payload = hashlib.sha256(body).hexdigest()
    assert payload == "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
    headers = {
        "Host": "examplebucket.s3.amazonaws.com",
        "Date": "Fri, 24 May 2013 00:00:00 GMT",
        "x-amz-date": "20130524T000000Z",
        "x-amz-storage-class": "REDUCED_REDUNDANCY",
        "x-amz-content-sha256": payload,
    }
    auth = s3.sign_request("PUT", "examplebucket.s3.amazonaws.com", s3.uri_encode_path("test$file.text"),
                           "", headers, payload, "AKIAIOSFODNN7EXAMPLE",
                           "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "20130524T000000Z")
    assert auth == (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
        "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, "
        "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd")


def test_uri_encoding_of_keys():
    assert s3.uri_encode_path("a b/c+d/é") == "/a%20b/c%2Bd/%C3%A9"
    assert s3.uri_encode_path("cygne-app-logs/AWSLogs/x_y.json.gz") == "/cygne-app-logs/AWSLogs/x_y.json.gz"


class StaticCreds:
    def __init__(self, token=None):
        self.c = s3.Credentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", token)

    def get(self):
        return self.c


def test_matches_botocore_signer():
    pytest.importorskip("botocore")
    import datetime as dt

    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
    body = b'{"Records":[]}'
    w = s3.S3Writer("example-bucket", "eu-north-1", StaticCreds("SESSIONTOKEN"))
    key = "cygne-app-logs/AWSLogs/000000000000/x y.json.gz"
    path, ours = w.build(key, body, "application/gzip", now=0)
    req = AWSRequest(method="PUT", url="https://example-bucket.s3.eu-north-1.amazonaws.com" + path,
                     data=body)
    for k in ("x-amz-acl", "content-md5", "content-type"):
        req.headers[k] = ours[k]
    S3SigV4Auth(Credentials("AKIDEXAMPLE", secret, "SESSIONTOKEN"), "s3", "eu-north-1").add_auth(req)
    theirs = req.headers["Authorization"]
    when = dt.datetime.strptime(req.headers["X-Amz-Date"], "%Y%m%dT%H%M%SZ")
    path, ours = w.build(key, body, "application/gzip",
                         now=when.replace(tzinfo=dt.timezone.utc).timestamp())
    signed = theirs.split("SignedHeaders=")[1].split(",")[0].split(";")
    assert set(signed) <= set(ours)
    hdrs = {k: ours[k] for k in signed}
    again = s3.sign_request("PUT", w.host, path, "", hdrs, ours["x-amz-content-sha256"],
                            "AKIDEXAMPLE", secret, "eu-north-1", ours["x-amz-date"])
    assert again.split("Signature=")[1] == theirs.split("Signature=")[1]


def test_writer_sends_acl_checksum_and_token():
    w = s3.S3Writer("b-1", "eu-north-1", StaticCreds("TOKEN"))
    _path, h = w.build("cygne-app-logs/k.json.gz", b"x", "application/gzip", now=0)
    assert h["x-amz-acl"] == "bucket-owner-full-control"
    assert h["content-md5"] and h["x-amz-security-token"] == "TOKEN"
    assert "x-amz-security-token" in h["authorization"]
    assert w.host == "b-1.s3.eu-north-1.amazonaws.com"

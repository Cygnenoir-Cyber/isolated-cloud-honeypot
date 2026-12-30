"""Minimal S3 client (Put, Get, ListObjectsV2, Delete) over HTTPS with SigV4.

Standard library only. Credentials come from the instance role through
IMDSv2. The instance reaches S3 through a gateway endpoint, so the regional
virtual-hosted endpoint is used.
"""

from __future__ import annotations

import base64
import builtins
import datetime as dt
import email.utils
import hashlib
import hmac
import http.client
import json
import ssl
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET  # nosec B405 - only S3 replies
from collections.abc import Mapping

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret: str, date: str, region: str, service: str) -> bytes:
    k = _sign(("AWS4" + secret).encode("utf-8"), date)
    k = _sign(k, region)
    k = _sign(k, service)
    return _sign(k, "aws4_request")


def uri_encode_path(key: str) -> str:
    """S3 canonical URI: each segment percent-encoded, '/' kept."""
    return "/" + "/".join(urllib.parse.quote(seg, safe="-_.~") for seg in key.split("/"))


def sign_request(method: str, host: str, path: str, query: str, headers: Mapping[str, str],
                 payload_hash: str, access_key: str, secret_key: str, region: str,
                 amz_date: str, service: str = "s3") -> str:
    """Return the Authorization header value. headers must include host and
    x-amz-date (and x-amz-content-sha256 for S3)."""
    canon = {k.lower().strip(): " ".join(str(v).strip().split()) for k, v in headers.items()}
    signed = ";".join(sorted(canon))
    canonical_headers = "".join(f"{k}:{canon[k]}\n" for k in sorted(canon))
    canonical_request = f"{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{payload_hash}"
    date = amz_date[:8]
    scope = f"{date}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    sig = hmac.new(signing_key(secret_key, date, region, service),
                   string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"


class Credentials:
    def __init__(self, access_key: str, secret_key: str, token: str | None = None,
                 expires: float = float("inf")) -> None:
        self.access_key = access_key
        self.secret_key = secret_key
        self.token = token
        self.expires = expires


class ImdsCredentials:
    """Instance role credentials from IMDSv2, refreshed 5 minutes early."""

    HOST = "169.254.169.254"

    def __init__(self, timeout: float = 2.0) -> None:
        self.timeout = timeout
        self._creds: Credentials | None = None
        self._lock = threading.Lock()

    def _call(self, method: str, path: str, headers: dict[str, str]) -> str:
        conn = http.client.HTTPConnection(self.HOST, 80, timeout=self.timeout)
        try:
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            body = resp.read(65536).decode("utf-8")
            if resp.status != 200:
                raise OSError(f"IMDS {path} returned {resp.status}")
            return body
        finally:
            conn.close()

    def get(self) -> Credentials:
        with self._lock:
            if self._creds and self._creds.expires - time.time() > 300:
                return self._creds
            token = self._call("PUT", "/latest/api/token",
                               {"X-aws-ec2-metadata-token-ttl-seconds": "300"})
            h = {"X-aws-ec2-metadata-token": token}
            role = self._call("GET", "/latest/meta-data/iam/security-credentials/", h)
            role = role.strip().splitlines()[0]
            data = json.loads(self._call(
                "GET", "/latest/meta-data/iam/security-credentials/" + urllib.parse.quote(role), h))
            exp = dt.datetime.strptime(data["Expiration"], "%Y-%m-%dT%H:%M:%SZ")
            self._creds = Credentials(data["AccessKeyId"], data["SecretAccessKey"], data["Token"],
                                      exp.replace(tzinfo=dt.timezone.utc).timestamp())
            return self._creds


def canonical_query(params: Mapping[str, str]) -> str:
    """SigV4 canonical query string: sorted, each name and value percent-encoded."""
    enc = lambda v: urllib.parse.quote(str(v), safe="-_.~")  # noqa: E731
    return "&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(params.items()))


_S3_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
LIST_MAX_PAGES = 20


class S3Bucket:
    """One bucket: put, get, list and delete, every request SigV4-signed.

    put sends bucket-owner-full-control and Content-MD5 (buckets with Object
    Lock require a checksum). get returns None on 404 and on 304 (the ETag
    given still matches).
    """

    def __init__(self, bucket: str, region: str, credentials, timeout: float = 20.0) -> None:
        self.bucket = bucket
        self.region = region
        self.credentials = credentials
        self.timeout = timeout
        self.host = f"{bucket}.s3.{region}.amazonaws.com"
        # Where to connect (tests point this at a local fake); the signed Host
        # header is always self.host.
        self.endpoint: tuple[str, int] = (self.host, 443)
        self.ssl_context: ssl.SSLContext | None = None
        # Seconds this host's clock is ahead of S3, from the last response.
        self.clock_offset: float | None = None

    # -- signing ------------------------------------------------------------
    def sign(self, method: str, path: str, query: str, body: bytes,
             extra: dict[str, str] | None = None, now: float | None = None) -> dict[str, str]:
        """Headers (authorization included) for one request."""
        creds = self.credentials.get()
        t = dt.datetime.fromtimestamp(time.time() if now is None else now, dt.timezone.utc)
        amz_date = t.strftime("%Y%m%dT%H%M%SZ")
        payload_hash = hashlib.sha256(body).hexdigest()
        headers = {"host": self.host, "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash}
        headers.update(extra or {})
        if creds.token:
            headers["x-amz-security-token"] = creds.token
        headers["authorization"] = sign_request(
            method, self.host, path, query, headers, payload_hash,
            creds.access_key, creds.secret_key, self.region, amz_date)
        return headers

    def build(self, key: str, body: bytes, content_type: str,
              now: float | None = None) -> tuple[str, dict[str, str]]:
        """Path and signed headers of a PutObject."""
        path = uri_encode_path(key)
        headers = self.sign("PUT", path, "", body, {
            "x-amz-acl": "bucket-owner-full-control",
            "content-md5": base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode("ascii"),
            "content-type": content_type,
            "content-length": str(len(body)),
        }, now)
        return path, headers

    # -- transport ----------------------------------------------------------
    def _connection(self) -> http.client.HTTPSConnection:
        ctx = self.ssl_context or ssl.create_default_context()
        host, port = self.endpoint
        return http.client.HTTPSConnection(host, port, timeout=self.timeout, context=ctx)

    def _call(self, method: str, path: str, query: str, body: bytes,
              headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        conn = self._connection()
        try:
            conn.request(method, path + ("?" + query if query else ""), body=body or None,
                         headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            try:
                sent = email.utils.parsedate_to_datetime(resp.getheader("Date") or "")
                self.clock_offset = time.time() - sent.timestamp()
            except (TypeError, ValueError, IndexError):
                pass
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    # -- operations ---------------------------------------------------------
    def put(self, key: str, body: bytes, content_type: str = "application/gzip") -> None:
        path, headers = self.build(key, body, content_type)
        status, _, detail = self._call("PUT", path, "", body, headers)
        if status != 200:
            raise OSError(f"S3 PUT {status}: {detail[:300]!r}")

    def get(self, key: str, etag: str | None = None, *,
            missing_ok: bool = False) -> tuple[bytes, str] | None:
        """(body, ETag), or None when the object is missing (404) or unchanged (304).

        missing_ok: also return None on 403. Without s3:ListBucket on the key,
        S3 answers a GET for a missing object with 403 AccessDenied, so callers
        reading a fixed key that may not exist yet pass True."""
        path = uri_encode_path(key)
        extra = {"if-none-match": etag} if etag else None
        headers = self.sign("GET", path, "", b"", extra)
        status, rh, data = self._call("GET", path, "", b"", headers)
        if status in (304, 404) or (missing_ok and status == 403):
            return None
        if status != 200:
            raise OSError(f"S3 GET {status}: {data[:300]!r}")
        return data, rh.get("etag", "")

    def list(self, prefix: str, start_after: str = "", max_keys: int = 1000) -> builtins.list[str]:
        """Keys under prefix after start_after (ListObjectsV2), following
        continuation tokens for at most LIST_MAX_PAGES pages of max_keys."""
        keys: list[str] = []
        token = ""  # nosec B105 - not a password
        for _ in range(LIST_MAX_PAGES):
            params = {"list-type": "2", "prefix": prefix, "max-keys": str(max_keys)}
            if start_after:
                params["start-after"] = start_after
            if token:
                params["continuation-token"] = token
            query = canonical_query(params)
            headers = self.sign("GET", "/", query, b"")
            status, _, data = self._call("GET", "/", query, b"", headers)
            if status != 200:
                raise OSError(f"S3 LIST {status}: {data[:300]!r}")
            root = ET.fromstring(data)  # nosec B314 - only S3 replies
            for item in root.findall(_S3_NS + "Contents"):
                k = item.findtext(_S3_NS + "Key")
                if k:
                    keys.append(k)
            token = root.findtext(_S3_NS + "NextContinuationToken") or ""
            if root.findtext(_S3_NS + "IsTruncated") != "true" or not token:
                break
        return keys

    def list_prefixes(self, prefix: str) -> builtins.list[str]:
        """Common prefixes one level below prefix (ListObjectsV2 with
        delimiter "/"), e.g. "captures/i-0abc/" for prefix "captures/",
        following continuation tokens for at most LIST_MAX_PAGES pages."""
        out: list[str] = []
        token = ""  # nosec B105 - not a password
        for _ in range(LIST_MAX_PAGES):
            params = {"list-type": "2", "prefix": prefix, "delimiter": "/"}
            if token:
                params["continuation-token"] = token
            query = canonical_query(params)
            headers = self.sign("GET", "/", query, b"")
            status, _, data = self._call("GET", "/", query, b"", headers)
            if status != 200:
                raise OSError(f"S3 LIST {status}: {data[:300]!r}")
            root = ET.fromstring(data)  # nosec B314 - only S3 replies
            for item in root.findall(_S3_NS + "CommonPrefixes"):
                p = item.findtext(_S3_NS + "Prefix")
                if p:
                    out.append(p)
            token = root.findtext(_S3_NS + "NextContinuationToken") or ""
            if root.findtext(_S3_NS + "IsTruncated") != "true" or not token:
                break
        return out

    def delete(self, key: str) -> None:
        path = uri_encode_path(key)
        headers = self.sign("DELETE", path, "", b"")
        status, _, data = self._call("DELETE", path, "", b"", headers)
        if status not in (200, 204, 404):
            raise OSError(f"S3 DELETE {status}: {data[:300]!r}")


S3Writer = S3Bucket  # the earlier name

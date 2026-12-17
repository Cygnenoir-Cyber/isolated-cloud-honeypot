#!/usr/bin/env python3
"""Build the AbuseIPDB lookup function's code as a reproducible zip.

    python scripts/build_lambda.py [--out-dir build]

The zip holds lambdas/abuseipdb_intel.py as abuseipdb_intel.py (handler
abuseipdb_intel.handler), with fixed times and modes, so the same source
gives the same bytes and the same S3 key. Prints {"path": ..., "sha256": ...}.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import zipfile
from typing import Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = (("lambdas/abuseipdb_intel.py", "abuseipdb_intel.py"),)


def build_intel_zip(out_dir: str) -> Tuple[str, str]:
    """Write abuseipdb-intel-<sha256>.zip into out_dir; returns (path, sha256)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, arcname in SOURCES:
            with open(os.path.join(ROOT, *rel.split("/")), "rb") as fh:
                data = fh.read().replace(b"\r\n", b"\n")  # Windows checkouts
            info = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    body = buf.getvalue()
    sha = hashlib.sha256(body).hexdigest()
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"abuseipdb-intel-{sha}.zip")
    with open(path, "wb") as fh:
        fh.write(body)
    return path, sha


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "build"))
    args = ap.parse_args(argv)
    path, sha = build_intel_zip(args.out_dir)
    print(json.dumps({"path": path, "sha256": sha}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

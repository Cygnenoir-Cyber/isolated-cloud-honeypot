#!/usr/bin/env python3
"""Build the reproducible zip for the AbuseIPDB lookup Lambda.

    python3 scripts/build_lambda.py [--out-dir build]

Prints one JSON line: {"path": ..., "sha256": ...}
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import zipfile
from typing import Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "lambdas", "abuseipdb_intel.py")
FIXED_TIME = (2020, 1, 1, 0, 0, 0)


def build_intel_zip(out_dir: str) -> Tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    with open(SOURCE, "rb") as fh:
        data = fh.read().replace(b"\r\n", b"\n")
    path = os.path.join(out_dir, "abuseipdb-intel.zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("abuseipdb_intel.py", FIXED_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        info.create_system = 3
        zf.writestr(info, data)
    with open(path, "rb") as fh:
        sha = hashlib.sha256(fh.read()).hexdigest()
    return path, sha


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default="build")
    args = ap.parse_args()
    path, sha = build_intel_zip(args.out_dir)
    print(json.dumps({"path": path, "sha256": sha}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

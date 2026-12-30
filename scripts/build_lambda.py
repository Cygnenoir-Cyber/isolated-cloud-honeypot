#!/usr/bin/env python3
"""Build the reproducible zips of the Lambda functions.

    python3 scripts/build_lambda.py [--out-dir build]

Prints one JSON line for each: {"path": ..., "sha256": ...}
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import zipfile
from typing import Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXED_TIME = (2020, 1, 1, 0, 0, 0)


# function -> {name in the zip: path in the repository}
_APP = ("__init__", "masking", "identity_filter", "checks", "restore", "rules/__init__")
FUNCTIONS = {
    "abuseipdb-intel": {"abuseipdb_intel.py": "lambdas/abuseipdb_intel.py"},
    "selftest": {"selftest.py": "lambdas/selftest.py"},
    "report": dict({"report.py": "lambdas/report.py", "honeypot/rules/rules.json": "honeypot/rules/rules.json"},
                   **{f"honeypot/{m}.py": f"honeypot/{m}.py" for m in _APP}),
}


def build_zip(name: str, out_dir: str) -> Tuple[str, str]:
    """(path, sha256) of a function's zip; the same bytes on every machine."""
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name + ".zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, rel in sorted(FUNCTIONS[name].items()):
            with open(os.path.join(ROOT, *rel.split("/")), "rb") as fh:
                data = fh.read().replace(b"\r\n", b"\n")
            info = zipfile.ZipInfo(arcname, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3
            zf.writestr(info, data)
    with open(path, "rb") as fh:
        return path, hashlib.sha256(fh.read()).hexdigest()


def build_intel_zip(out_dir: str) -> Tuple[str, str]:
    return build_zip("abuseipdb-intel", out_dir)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", default="build")
    args = ap.parse_args()
    for name in FUNCTIONS:
        path, sha = build_zip(name, args.out_dir)
        print(json.dumps({"path": path, "sha256": sha}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

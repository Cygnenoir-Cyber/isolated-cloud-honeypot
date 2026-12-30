#!/usr/bin/env python3
"""Run the honeypot locally for development, with no AWS at all.

Creates local-run/ with a self-signed certificate (needs the openssl CLI),
a throwaway operator credential, and a config that writes the would-be S3
objects under local-run/out/. Ports default to 8080 and 8443.

    python scripts/run_local.py            # start
    python scripts/run_local.py --reset    # new credential and database
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess  # nosec B404 - fixed commands, no shell
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=os.path.join(ROOT, "local-run"))
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--destination", default="both", choices=["regional", "central", "both", "none"])
    args = ap.parse_args()

    d = args.dir
    if args.reset and os.path.isdir(d):
        shutil.rmtree(d)
    os.makedirs(d, exist_ok=True)
    cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
    if not os.path.exists(cert):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",  # nosec B603, B607
                        "ec_paramgen_curve:prime256v1", "-nodes", "-days", "30",
                        "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                       check=True, capture_output=True)
    cred = os.path.join(d, "credential.json")
    if not os.path.exists(cred):
        from scripts.make_credential import main as make
        make(["--out", cred, "--username", "op-local",
              "--password-file", os.path.join(d, "operator-password.txt")])
    cfg = {
        "target": "honeypot-local", "env": "dev",
        "account_id": "000000000000", "region": "local-1", "instance_id": "local",
        "bind": "127.0.0.1", "http_port": args.http_port, "https_port": args.https_port,
        "tls_cert": cert, "tls_key": key, "db_path": os.path.join(d, "captures.db"),
        "credential_path": cred, "persona_seed": secrets.token_hex(12),
        "log_destination": args.destination, "regional_bucket": "regional-bucket",
        "central_account_id": "111111111111", "central_region": "local-2",
        "sink": "local", "local_dir": os.path.join(d, "out"), "batch_interval": 60,
        "export_interval": 60,
    }
    cfg_path = os.path.join(d, "config.json")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    print(f"operator password: {os.path.join(d, 'operator-password.txt')}", file=sys.stderr)
    from honeypot.__main__ import main as run
    return run(["--config", cfg_path])


if __name__ == "__main__":
    sys.exit(main())

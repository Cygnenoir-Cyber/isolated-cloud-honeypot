"""Run the honeypot: python3 -m honeypot --config /etc/honeypot/config.json"""

from __future__ import annotations

import argparse
import signal
import sys
import threading

from .config import Config
from .server import App


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="honeypot")
    parser.add_argument("--config", required=True, help="path to config.json")
    args = parser.parse_args(argv)
    cfg = Config.load(args.config)
    app = App(cfg)
    if app.auth is None:
        print("warning: no operator credential; /login will never succeed", file=sys.stderr)
    stop = threading.Event()

    def _stop(signum, frame):  # noqa: ARG001
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    app.start()
    print(f"listening on {cfg.bind}:{cfg.http_port}"
          + (f" and {cfg.https_port} (TLS)" if cfg.tls_cert else ""), file=sys.stderr)
    while not stop.wait(1.0):
        pass
    print("stopping: flushing logs and captures", file=sys.stderr)
    app.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

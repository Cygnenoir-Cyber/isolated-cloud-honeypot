"""Checks of the running sensor, and what it tells the functions outside.

The self-test function (lambdas/selftest.py) sends harmless test attacks
from outside the honeypot's network, the way an attacker would arrive. It
announces them in selftest/control.json: the hashes of the one-time markers
the next run will carry, the made-up passwords the last run used, and how
its checks went. This module reads that file, recognises the markers (each
one works once), looks for the used passwords in SQLite, tries to connect
out, compares the clock with S3 and writes status/<instance>.json.
"""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set

from . import checks
from .intel import _get_missing_ok
from .store import SELF_TEST

CONTROL_KEY = "selftest/control.json"
STATUS_PREFIX = "status/"
MARKER_HEADER = "X-Request-Id"
CLOCK_MAX_S = 300.0
HOUR_S, DAY_S = 3600.0, 86400.0
RESULT_MAX_AGE_S = 3 * HOUR_S  # no result for this long: the test itself is dead
FAILURES_ALLOWED = 1  # a second failure in a row marks the data unverified
# A well-known address that answers on 443. Reaching it means the seal is
# broken. The attempt shows up as a REJECT in the flow logs once a day.
EGRESS_PROBE = ("1.1.1.1", 443)


def can_connect_out(addr=EGRESS_PROBE, timeout: float = 4.0) -> bool:
    try:
        socket.create_connection(addr, timeout=timeout).close()
        return True
    except OSError:
        return False


def listening_ports(paths=("/proc/net/tcp", "/proc/net/tcp6")) -> Optional[Set[int]]:
    """TCP ports open to other machines, or None where /proc does not say."""
    out: Set[int] = set()
    read = False
    for path in paths:
        try:
            with open(path, encoding="ascii") as fh:
                lines = fh.read().splitlines()[1:]
        except OSError:
            continue
        read = True
        for line in lines:
            f = line.split()
            if len(f) < 4 or f[3] != "0A":  # 0A = LISTEN
                continue
            host, _, port = f[1].rpartition(":")
            if (len(host) == 8 and host.endswith("7F")) or host == "0" * 24 + "01000000":
                continue  # loopback only
            out.add(int(port, 16))
    return out if read else None


class SelfCheck:
    def __init__(self, app: Any, probe=can_connect_out, ports=listening_ports) -> None:
        self.app = app
        self._probe = probe
        self._ports = ports
        self._lock = threading.Lock()
        self._markers: Set[str] = set()
        self._used: Set[str] = set()
        self.passwords: List[str] = []
        self._scanned: Set[str] = set()
        self._etag: Optional[str] = None
        self.result: Dict[str, Any] = {}
        self.own: Dict[str, Any] = {}  # check name -> {"ok": bool, "at": time}

    # -- markers ----------------------------------------------------------------
    def take(self, value: Optional[str]) -> bool:
        """True when value is an announced marker that was not used before."""
        if not value or len(value) > 128:
            return False
        h = hashlib.sha256(value.encode("latin-1", "replace")).hexdigest()
        with self._lock:
            if h not in self._markers:
                return False
            self._markers.discard(h)
            self._used.add(h)
            return True

    # -- state ------------------------------------------------------------------
    @property
    def last_pass(self) -> Optional[float]:
        v = self.result.get("last_pass")
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

    @property
    def unverified(self) -> bool:
        failures, at = self.result.get("failures"), self.result.get("at")
        if not isinstance(at, (int, float)) or isinstance(at, bool):
            at = self.app.started
        return (isinstance(failures, int) and failures > FAILURES_ALLOWED
                or time.time() - at > RESULT_MAX_AGE_S or not self.own_ok)

    @property
    def own_ok(self) -> bool:
        return all(c["ok"] for c in list(self.own.values()))

    def _note(self, name: str, ok: bool) -> None:
        self.own[name] = {"ok": bool(ok), "at": round(time.time(), 1)}
        if not ok:
            print(f"self-check failed: {name}", file=sys.stderr)

    # -- jobs -------------------------------------------------------------------
    def sync(self) -> None:
        got = _get_missing_ok(self.app.bucket, CONTROL_KEY, self._etag)
        if not got:
            return
        body, self._etag = got
        doc = json.loads(body.decode("utf-8"))
        strings = lambda k, n: [str(x)[:128] for x in (doc.get(k) or [])[:n]]  # noqa: E731
        with self._lock:
            self._markers = set(strings("markers", 32)) - self._used
            self._used &= set(strings("markers", 32))
        self.passwords = strings("passwords", 8)
        self.result = doc.get("result") if isinstance(doc.get("result"), dict) else {}
        fresh = [p for p in self.passwords if p not in self._scanned]
        if fresh:
            self.scan(fresh)

    def scan(self, passwords: List[str]) -> None:
        """Look for used test passwords in the recent rows of SQLite."""
        store, last, bad = self.app.store, 0, 0
        first = store.query("SELECT MIN(id) AS i FROM requests WHERE ts >= ?", (time.time() - 3 * HOUR_S,))[0]["i"]
        last = int(first or 0) - 1
        while first is not None:
            rows = store.requests_after(last, 1000)
            if not rows:
                break
            bad += sum(1 for r in rows if checks.contains_any(r, passwords))
            last = int(rows[-1]["id"])
        self._scanned = set(passwords)
        self._note("password", bad == 0)

    def egress(self) -> None:
        self._note("egress", not self._probe())

    def clock(self) -> None:
        offset = getattr(self.app.bucket, "clock_offset", None)
        if offset is not None:
            self._note("clock", abs(offset) < CLOCK_MAX_S)

    def ports(self) -> None:
        found = self._ports()
        if found is not None:
            self._note("ports", found <= {self.app.cfg.http_port, self.app.cfg.https_port})

    def write_status(self) -> None:
        """What the functions outside need to know. Holds the names this
        sensor shows and has, so the reporting function can remove them."""
        app = self.app
        doc = {
            "instance": app.cfg.instance_id, "sensor_id": app.cfg.sensor_id, "at": round(time.time(), 1),
            "started": app.started, "release": app.cfg.release_sha256, "rules": app.rules.version,
            "checks": self.own, "unverified": self.unverified, "last_pass": self.last_pass,
            "held": dict(app.store.held_counts()), "operators": sorted(app.store.operator_ips()),
            "identity": sorted(v for v in {app.persona.site, app.persona.brand, app.persona.slug,
                                           app.persona.cert_name,
                                           socket.gethostname(), app.cfg.instance_id, app.cfg.account_id,
                                           app.cfg.regional_bucket} if v),
        }
        app.bucket.put(f"{STATUS_PREFIX}{app.cfg.instance_id}.json", json.dumps(doc, sort_keys=True).encode("utf-8"),
                       "application/json")


__all__ = ["SelfCheck", "SELF_TEST", "CONTROL_KEY", "MARKER_HEADER", "STATUS_PREFIX"]

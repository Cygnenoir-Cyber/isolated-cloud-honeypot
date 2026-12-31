"""Listeners, the TLS ClientHello peek, and the App that ties it together."""

from __future__ import annotations

import builtins
import contextlib
import datetime as dt
import gzip
import hashlib
import http.server
import os
import secrets
import socket
import ssl
import sys
import threading
import time
from typing import Any, Callable

from . import (
    checks,
    cygne_access,
    fingerprint,
    geo,
    intel,
    masking,
    pages,
    persona,
    restore,
    rules,
    selfcheck,
    site_pages,
)
from .auth import OperatorAuth, load_credential
from .config import Config
from .handler import BODY_SAMPLE, DST, HEADER_VALUE_MAX, HTML, JSON, NO_BODY_SAMPLE_ROUTES, TEXT, Handler, decoy_headers
from .masking import mask_username
from .selfcheck import MARKER_HEADER
from .store import OPERATOR, SELF_TEST, VISITOR, Store, export_lines

PEEK_MAX = 16 * 1024 + 5
PEEK_WAIT_S = 5.0
SOCKET_TIMEOUT_S = 10.0


def peek_first_bytes(sock: socket.socket, wait_s: float = PEEK_WAIT_S) -> bytes:
    """Peek (without consuming) until a full first TLS record is visible, or
    the client sent something that is not TLS, or wait_s passes."""
    deadline = time.monotonic() + wait_s
    data = b""
    while True:
        data = sock.recv(PEEK_MAX, socket.MSG_PEEK)
        if not data:
            return b""
        need = fingerprint.tls_record_complete(data)
        if need is None or len(data) >= need or time.monotonic() > deadline:
            return data
        time.sleep(0.05)


class Listener(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], app: App, name: str,
                 tls_ctx: ssl.SSLContext | None = None) -> None:
        self.app = app
        self.listener_name = name
        self.tls_ctx = tls_ctx
        self.local = threading.local()
        self.slots = threading.BoundedSemaphore(app.cfg.max_connections)
        super().__init__(addr, Handler)

    def process_request(self, request, client_address) -> None:  # type: ignore[override]
        # Taken without waiting and released when the connection ends, so not a `with`.
        if not self.slots.acquire(blocking=False):  # pylint: disable=consider-using-with
            self.app.dropped_connections += 1
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:  # type: ignore[override]
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address) -> None:  # type: ignore[override]
        """One line, no traceback with attacker bytes in it."""
        exc = sys.exc_info()[1]
        print(f"{self.listener_name}: connection error {type(exc).__name__}", file=sys.stderr)

    def finish_request(self, request, client_address) -> None:  # type: ignore[override]
        request.settimeout(SOCKET_TIMEOUT_S)
        self.local.tls = {}
        self.local.plain_on_tls = False
        try:
            first = peek_first_bytes(request)
        except (socket.timeout, OSError):
            self.app.record_connection(self, client_address, "idle", None, b"")
            return
        if not first:
            self.app.record_connection(self, client_address, "empty", None, b"")
            return
        is_tls = first[0] == 0x16
        info = fingerprint.tls_summary(first) if is_tls else {}
        if self.tls_ctx is None:
            if is_tls:  # TLS sent to the plain HTTP port
                self.app.record_connection(self, client_address, "tls_on_http", info, first[:64])
                return
            self.RequestHandlerClass(request, client_address, self)
            return
        if not is_tls:
            self.local.plain_on_tls = True
            self.RequestHandlerClass(request, client_address, self)
            return
        try:
            conn = self.tls_ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            detail = dict(info, error=type(exc).__name__ + ":" + str(getattr(exc, "reason", ""))[:80])
            self.app.record_connection(self, client_address, "tls_error", detail, first[:64])
            return
        try:
            cipher = conn.cipher()
            info["tls_version"] = conn.version()
            info["tls_cipher"] = cipher[0] if cipher else None
            self.local.tls = info
            self.RequestHandlerClass(conn, client_address, self)
        finally:
            with contextlib.suppress(OSError):
                conn.close()


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


class LocalBucket:
    """Development bucket: objects are files under root. Same methods as
    s3.S3Bucket; the ETag is the sha256 hex of the body."""

    def __init__(self, root: str) -> None:
        self.root = root

    def _path(self, key: str) -> str:
        base = os.path.abspath(self.root)
        path = os.path.abspath(os.path.join(base, *key.split("/")))
        if os.path.commonpath([base, path]) != base:
            raise ValueError("key outside the bucket")
        if os.name == "nt":  # S3 keys are long; lift the Windows MAX_PATH limit
            path = "\\\\?\\" + path
        return path

    def put(self, key: str, body: bytes, content_type: str = "application/gzip") -> None:
        path = self._path(key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(body)

    __call__ = put  # the earlier sink interface: sink(key, body)

    def get(self, key: str, etag: str | None = None) -> tuple[bytes, str] | None:
        path = self._path(key)
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            body = fh.read()
        tag = hashlib.sha256(body).hexdigest()
        if etag is not None and etag == tag:
            return None
        return body, tag

    def list(self, prefix: str, start_after: str = "", max_keys: int = 1000) -> builtins.list[str]:
        root = os.path.abspath(self.root)
        keys: list[str] = []
        for dirpath, _, filenames in os.walk(root):
            for fn in filenames:
                key = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
                if key.startswith(prefix) and key > start_after:
                    keys.append(key)
        return sorted(keys)[:max_keys * 20]

    def list_prefixes(self, prefix: str) -> builtins.list[str]:
        """Common prefixes one level below prefix, like S3Bucket.list_prefixes:
        the directories there, e.g. "captures/i-0abc/" for "captures/"."""
        head, _, partial = prefix.rpartition("/")
        try:
            path = self._path(head) if head else os.path.abspath(self.root)
            names = os.listdir(path)
        except (OSError, ValueError):
            return []
        lead = head + "/" if head else ""
        return sorted(lead + n + "/" for n in names
                      if n.startswith(partial) and os.path.isdir(os.path.join(path, n)))

    def delete(self, key: str) -> None:
        path = self._path(key)
        if os.path.isfile(path):
            os.remove(path)


LocalSink = LocalBucket  # the earlier name


class _SinkBucket:
    """Adapts an old-style sink(key, body) to the bucket interface: writes go
    to the sink, reads find nothing."""

    def __init__(self, sink: Callable[[str, bytes], None]) -> None:
        self.sink = sink

    def put(self, key: str, body: bytes, content_type: str = "application/gzip") -> None:
        self.sink(key, body)

    __call__ = put

    def get(self, key: str, etag: str | None = None) -> tuple[bytes, str] | None:
        return None

    def list(self, prefix: str, start_after: str = "", max_keys: int = 1000) -> builtins.list[str]:
        return []

    def delete(self, key: str) -> None:
        return None


class _Job:
    def __init__(self, name: str, interval_s: float, fn: Callable[[], Any], due: float) -> None:
        self.name = name
        self.interval_s = interval_s
        self.fn = fn
        self.due = due


def outbox_key(account: str, region: str, now: float) -> str:
    """Staging key for central files (the forwarder builds the final key)."""
    t = dt.datetime.fromtimestamp(now, dt.timezone.utc)
    return f"outbox/central/{t:%Y%m%dT%H%M%S}Z_{cygne_access.sortable_suffix(now)}.json.gz"


INTEL_SLOW_S = 300.0
INTEL_TICK_S = 15.0


class App:
    def __init__(self, cfg: Config, bucket_factory: Callable[[str], Any] | None = None,
                 sink_factory: Callable[[str], Callable[[str, bytes], None]] | None = None,
                 auth: OperatorAuth | None = None, store: Store | None = None) -> None:
        self.cfg = cfg
        self.started = time.time()
        self.persona = persona.Persona(cfg.persona_seed, cfg.site_name, cfg.server_header)
        self.decoy_headers = decoy_headers(self.persona)
        self.rules = rules.load()
        self.masker = masking.Masker(masking.load_key(cfg.mask_key_path))
        self.sessions = checks.Sessions()
        self.seen = checks.Seen()
        self.dropped_connections = 0
        self.store = store or Store(cfg.db_path)
        self.store.mask_stored(self.masker)
        self.selfcheck = selfcheck.SelfCheck(self)
        self.auth = auth
        if self.auth is None and cfg.credential_path and os.path.exists(cfg.credential_path):
            username, encoded = load_credential(cfg.credential_path)
            self.auth = OperatorAuth(self.store, username, encoded)
        if bucket_factory is None:
            if sink_factory is not None:
                factory = sink_factory
                bucket_factory = lambda name: _SinkBucket(factory(name))  # noqa: E731
            else:
                bucket_factory = self._default_bucket_factory()
        # The regional bucket: logs, captures, intel exchange, history restore.
        self.bucket = bucket_factory(cfg.regional_bucket)
        bucket_sink = self.bucket.put
        dests: list[cygne_access.Destination] = []
        if cfg.log_destination in ("regional", "both"):
            dests.append(cygne_access.Destination("regional", cfg.account_id, cfg.region, bucket_sink))
        if cfg.log_destination in ("central", "both"):
            dests.append(cygne_access.Destination("central", cfg.central_account_id, cfg.central_region,
                                                  bucket_sink, key_fn=outbox_key))
        self.batcher = cygne_access.Batcher(dests, interval=cfg.batch_interval,
                                            on_error=self._log_error)
        self.geo: geo.Geo | None = None
        if cfg.geo_city_db or cfg.geo_asn_db:
            try:
                self.geo = geo.Geo(cfg.geo_city_db, cfg.geo_asn_db)
            except Exception as exc:  # noqa: BLE001 - run without locations
                self._log_error("geo", exc)
        # After an AbuseIPDB key is saved the console sets this a few minutes
        # ahead; until then intel_sync runs on every tick instead of every 5 min.
        self.intel_fast_until: float = 0.0
        self.intel_state: dict[str, str] = {}
        self._intel_synced = 0.0
        self._jobs: list[_Job] = []
        self._jobs_lock = threading.Lock()
        self._stop = threading.Event()
        self._jobs_thread: threading.Thread | None = None
        self.restore_thread: threading.Thread | None = None
        self.listeners: list[Listener] = []

    def _default_bucket_factory(self) -> Callable[[str], Any]:
        if self.cfg.sink == "local":
            return lambda bucket: LocalBucket(os.path.join(self.cfg.local_dir, bucket or "bucket"))
        from .s3 import ImdsCredentials, S3Bucket
        creds = ImdsCredentials()
        return lambda bucket: S3Bucket(bucket, self.cfg.region, creds)

    @staticmethod
    def _log_error(where: str, exc: BaseException) -> None:
        print(f"{where}: {exc!r}", file=sys.stderr)

    def info(self) -> dict[str, str]:
        return {
            "instance": self.cfg.instance_id,
            "region": self.cfg.region,
            "started": dt.datetime.fromtimestamp(self.started, dt.timezone.utc).isoformat(),
            "log destination": self.cfg.log_destination,
            "files written": str(self.batcher.files_written),
            "records dropped": str(self.batcher.dropped),
            "connections dropped": str(self.dropped_connections),
            "sensor id": self.cfg.sensor_id or "none",
            "rule set": self.rules.version,
            "data": ("no self-test has passed yet" if not self.selfcheck.result.get("failures")
                     and not self.selfcheck.last_pass and self.selfcheck.own_ok else
                     "unverified" if self.selfcheck.unverified else "verified"),
        }

    # -- recording --------------------------------------------------------------
    def record_connection(self, server: Listener, client_address, kind: str,
                          info: dict[str, Any] | None, first: bytes) -> None:
        info = info or {}
        try:
            self.store.add_connection({
                "ts": time.time(), "listener": server.listener_name,
                "src_ip": client_address[0], "src_port": client_address[1], "kind": kind,
                "detail": info.get("error"), "first_bytes": first,
                "ja3_hash": info.get("ja3_hash"), "ja4": info.get("ja4"), "sni": info.get("sni"),
            })
        except Exception as exc:  # noqa: BLE001
            self._log_error("record_connection", exc)

    def document(self, route: str) -> tuple[bytes, str] | None:
        """(body, content type) of a fixed page, rendered once per start."""
        p = self.persona
        make: dict[str, tuple[Callable[[Any], bytes], str]] = {
            "/": (site_pages.landing, HTML), "/pricing": (site_pages.pricing, HTML),
            "/docs": (site_pages.docs, HTML), "/status": (site_pages.status, HTML),
            "/{stylesheet}": (site_pages.css, "text/css; charset=utf-8"),
            "/robots.txt": (pages.robots, TEXT), "/sitemap.xml": (pages.sitemap, "application/xml"),
            "/llms.txt": (pages.llms_txt, "text/markdown; charset=utf-8"),
            "/.well-known/security.txt": (pages.security_txt, TEXT),
            "/openapi.json": (pages.openapi, JSON), "/swagger.json": (pages.openapi, JSON),
            "/.env": (pages.dotenv, TEXT), "/.git/config": (pages.git_config, TEXT),
            "/config.json": (pages.config_json, JSON), "/api/v1/status": (pages.status_json, JSON),
        }
        if route not in make:
            return None
        fn, ctype = make[route]
        if route not in p.pages:
            p.pages[route] = fn(p)
        return p.pages[route], ctype

    def record_request(self, h: Handler) -> None:
        ctx = h.ctx
        tls = h.tls_info
        raw_headers = h.headers_list()
        names = [n for n, _ in raw_headers]
        hdr = getattr(h, "headers", None)
        route = ctx.get("route") or "/{malformed}"
        listener = h.server.listener_name + ("-plain" if h.plain_on_tls else "")
        latency = (time.monotonic() - h.t0) * 1000.0
        status = h.resp_status or 400
        raw_body = h.body or b""
        # Everything below uses the masked request. Nothing raw is stored,
        # exported, logged or hashed. Values are clipped after masking, so a
        # cut never leaves half a password behind.
        m = self.masker.request(ctx.get("path") or "", ctx.get("query") or "", raw_headers, raw_body)
        if ctx.get("canary_label"):  # keep the label, not the planted value
            drop = self.persona.without_secrets
            m.path, m.query, m.headers = drop(m.path), drop(m.query), [[drop(k), drop(v)] for k, v in m.headers]
            m.body = drop(m.body.decode("latin-1")).encode("latin-1", "replace")
        headers = [[k, v[:HEADER_VALUE_MAX]] for k, v in m.headers]
        ua, host = m.header("User-Agent"), m.header("Host")
        ua_class, ua_family = fingerprint.classify_user_agent(ua)
        no_body = route in NO_BODY_SAMPLE_ROUTES
        sample = b"" if no_body else m.body[:BODY_SAMPLE]
        kind_of = OPERATOR if ctx.get("operator") else VISITOR
        if kind_of == VISITOR and self.selfcheck.take(hdr.get(MARKER_HEADER) if hdr is not None else None):
            kind_of = SELF_TEST
        method = h.command if (h.command and cygne_access.METHOD_RE.match(h.command)) else "INVALID"
        if ctx.get("malformed"):
            method = "INVALID"
        path, query = m.path[:4096], m.query[:4096]
        auth = ctx.get("auth") or "none"
        canary = ctx.get("canary")
        attempted = mask_username(ctx.get("attempted_user"))
        order_hash = fingerprint.header_order_hash(names) if names else None
        src_ip = h.client_address[0]
        row = {
            "ts": h.ts, "listener": listener, "src_ip": src_ip,
            "src_port": h.client_address[1], "method": m.scrub(h.command or "")[:32] or None,
            "path": path, "query": query or None, "route": route,
            "http_version": (h.request_version or "")[:16], "host": (host or "")[:255] or None,
            "host_kind": fingerprint.host_kind(host), "user_agent": (ua or "")[:1024] or None,
            "ua_class": ua_class, "ua_family": ua_family,
            "headers_json": json_dumps(headers), "header_order_hash": order_hash,
            "content_length": ctx.get("content_length"), "body_read": len(raw_body),
            "body_sha256": None if no_body else m.body_sha256,
            "body_sample": sample or None,
            "status": status, "resp_bytes": h.resp_bytes, "latency_ms": round(latency, 1),
            "auth": auth, "attempted_user": attempted, "canary": canary,
            "tls_version": tls.get("tls_version"), "tls_cipher": tls.get("tls_cipher"),
            "ja3": tls.get("ja3"), "ja3_hash": tls.get("ja3_hash"), "ja4": tls.get("ja4"),
            "sni": m.scrub(tls["sni"]) if tls.get("sni") else tls.get("sni"),
            "alpn": tls.get("alpn"), "tls_offered": tls.get("tls_versions"),
            "operator": kind_of, "canary_label": ctx.get("canary_label"),
            "session_id": self.sessions.id_for(src_ip, tls.get("ja4") or order_hash or "", h.ts),
            "rules_version": self.rules.version, "release": self.cfg.release_sha256 or None,
            "last_pass": self.selfcheck.last_pass, "unverified": 1 if self.selfcheck.unverified else 0,
        }
        found = self.rules.match(row) if kind_of != OPERATOR else []
        row["rules_json"] = json_dumps(found)
        if kind_of != OPERATOR:
            why = checks.check_record(row, self.rules, time.time(), self.seen, self.selfcheck.passwords)
            if self.auth and attempted == self.auth.username:
                why = [*why, "operator_name"]  # the operator mistyping, or somebody who knows the name
            row["held"] = ",".join(why) or None
        self.store.add_request(row)
        kind = fingerprint.client_kind(ua_class)
        client: dict[str, Any] = {"first_party": False}
        if ua_family not in ("none", "unknown"):
            client["name"] = ua_family
        if kind:
            client["kind"] = kind
        tags = {
            "listener": listener, "ua_class": ua_class,
            "host_kind": fingerprint.host_kind(host), "app_region": self.cfg.region,
            "ja3": tls.get("ja3_hash"), "ja4": tls.get("ja4"), "tls": tls.get("tls_version"),
            "sni": "present" if tls.get("sni") else ("absent" if tls else None),
            "canary": canary, "instance": self.cfg.instance_id,
            "operator": "1" if kind_of == OPERATOR else None,
            "selftest": "1" if kind_of == SELF_TEST else None,
            "session": row["session_id"], "rules": " ".join(f["id"] for f in found) or None,
        }
        rec = cygne_access.record(
            target=self.cfg.target, env=self.cfg.env, method=method, route=route, status=status,
            source_ip=src_ip, account=self.cfg.account_id, region=self.cfg.region,
            path=path or None, query=query or None, user_agent=ua, latency_ms=latency,
            response_bytes=h.resp_bytes, user=ctx.get("user") or attempted,
            auth=auth, actor=ctx.get("actor"), client=client, dst=DST.get(route), tags=tags,
            event_time=h.ts)
        self.batcher.add(rec)

    # -- capture export ---------------------------------------------------------
    def export_captures(self) -> list[str]:
        """Write new rows to captures/<instance>/... as gzip JSON Lines."""
        keys: list[str] = []
        for table, getter in (("requests", self.store.requests_after),
                              ("connections", self.store.connections_after)):
            last = int(self.store.get_meta("exported_" + table, "0") or 0)
            skip = restore.restored_id_ranges(self.store, table)
            while True:
                for lo, hi in skip:  # jump over a block of restored rows
                    if lo <= last < hi:
                        last = hi
                rows = getter(last, 5000)
                if not rows:
                    break
                top = int(rows[-1]["id"])
                # Restored rows came from S3 and must not go back. Read the
                # blocks after the rows: a block is committed with its rows,
                # so every restored row seen here is in a block seen here.
                skip = restore.restored_id_ranges(self.store, table)
                # A row that still shows a test password never leaves the host.
                rows = [r for r in rows if not any(lo < int(r["id"]) <= hi for lo, hi in skip)
                        and checks.PRIVATE not in (r.get("held") or "")]
                if not rows:
                    last = top
                    self.store.set_meta("exported_" + table, str(last))
                    continue
                now = time.time()
                t = dt.datetime.fromtimestamp(now, dt.timezone.utc)
                key = (f"captures/{self.cfg.instance_id}/{t:%Y/%m/%d}/"
                       f"{table}_{t:%Y%m%dT%H%M%S}Z_{secrets.token_hex(4)}{restore.MASKED_SUFFIX}")
                body = gzip.compress(("\n".join(export_lines(rows, table)) + "\n").encode("utf-8"))
                self.bucket.put(key, body)
                last = top
                self.store.set_meta("exported_" + table, str(last))
                keys.append(key)
        self.store.prune(self.cfg.max_db_age_days * 86400, self.cfg.max_db_rows)
        if self.auth is not None:
            from .auth import SESSION_ABSOLUTE_S, SESSION_IDLE_S
            self.store.delete_expired_sessions(SESSION_IDLE_S, SESSION_ABSOLUTE_S, time.time())
        return keys

    # -- background jobs --------------------------------------------------------
    def add_job(self, name: str, interval_s: float, fn: Callable[[], Any]) -> None:
        """Run fn every interval_s seconds (first run one interval from now) on
        the single jobs thread. Exceptions are logged; the job runs again."""
        with self._jobs_lock:
            self._jobs.append(_Job(name, float(interval_s), fn, time.monotonic() + interval_s))

    def start_jobs(self) -> None:
        if self._jobs_thread is None:
            self._jobs_thread = threading.Thread(target=self._jobs_loop, name="jobs", daemon=True)
            self._jobs_thread.start()

    def _jobs_loop(self) -> None:
        while not self._stop.is_set():
            with self._jobs_lock:
                jobs = list(self._jobs)
            now = time.monotonic()
            for job in jobs:
                if self._stop.is_set():
                    return
                if job.due > now:
                    continue
                try:
                    job.fn()
                except Exception as exc:  # noqa: BLE001 - a failing job never stops the others
                    self._log_error("job " + job.name, exc)
                job.due = time.monotonic() + job.interval_s
            with self._jobs_lock:
                nxt = min((j.due for j in self._jobs), default=time.monotonic() + 1.0)
            self._stop.wait(min(1.0, max(0.01, nxt - time.monotonic())))

    def _geo_job(self) -> None:
        if self.geo is not None:
            geo.enrich(self.store, self.geo)

    def _intel_pending_job(self) -> None:
        if self.cfg.intel_enabled:
            intel.write_pending(self.store, self.bucket, self.cfg.instance_id, time.time())

    def _intel_sync_job(self) -> None:
        if not self.cfg.intel_enabled:
            return
        now = time.time()
        if now - self._intel_synced < INTEL_SLOW_S and now >= self.intel_fast_until:
            return
        self._intel_synced = now
        intel.sync_results(self.store, self.bucket, self.intel_state)

    # -- lifecycle ------------------------------------------------------------
    def _restore_job(self) -> None:
        """Reload recent history from S3 (see restore.py). Restored rows get
        ids in a reserved block below later live rows, and export skips that
        block, so nothing restored is exported again."""
        try:
            n = restore.restore_history(
                self.store, self.bucket, min(self.cfg.max_db_age_days * 86400, restore.MAX_AGE_S),
                min(self.cfg.max_db_rows, restore.MAX_ROWS), time.time(), self.masker)
            if n:
                print(f"restored {n} rows of history", file=sys.stderr)
        except Exception as exc:  # noqa: BLE001 - run without history
            self._log_error("restore", exc)

    def _first_checks(self) -> None:
        for fn in (self.selfcheck.ports, self.selfcheck.egress, self.selfcheck.sync, self.selfcheck.clock,
                   self.selfcheck.write_status):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001
                self._log_error("check " + fn.__name__, exc)

    def start(self) -> None:
        # Decided before the listeners add live rows: restore only into an
        # empty store (a fresh instance after an update).
        want_restore = self.store.request_count() == 0
        self.listeners.append(Listener((self.cfg.bind, self.cfg.http_port), self, "http"))
        if self.cfg.tls_cert and self.cfg.tls_key:
            ctx = tls_context(self.cfg.tls_cert, self.cfg.tls_key)
            self.listeners.append(Listener((self.cfg.bind, self.cfg.https_port), self, "https", ctx))
        for lst in self.listeners:
            threading.Thread(target=lst.serve_forever, name="listen-" + lst.listener_name,
                             daemon=True).start()
        self.batcher.start()
        self.add_job("export", self.cfg.export_interval, self.export_captures)
        self.add_job("geo", 60.0, self._geo_job)
        self.add_job("intel_pending", INTEL_SLOW_S, self._intel_pending_job)
        self.add_job("intel_sync", INTEL_TICK_S, self._intel_sync_job)
        if self.cfg.selftest_enabled:
            self.add_job("selftest", 60.0, self.selfcheck.sync)
            self.add_job("clock", selfcheck.HOUR_S, self.selfcheck.clock)
            self.add_job("ports", selfcheck.HOUR_S, self.selfcheck.ports)
            self.add_job("egress", selfcheck.DAY_S, self.selfcheck.egress)
            self.add_job("status", self.cfg.export_interval, self.selfcheck.write_status)
            threading.Thread(target=self._first_checks, name="first-checks", daemon=True).start()
        self.start_jobs()
        if want_restore:  # in the background: the honeypot answers meanwhile
            self.restore_thread = threading.Thread(target=self._restore_job, name="restore", daemon=True)
            self.restore_thread.start()

    def stop(self) -> None:
        for lst in self.listeners:
            lst.shutdown()
            lst.server_close()
        self._stop.set()
        if self._jobs_thread is not None:  # let a running export finish first
            self._jobs_thread.join(timeout=30)
        try:
            self.batcher.close()
        except Exception as exc:  # noqa: BLE001
            self._log_error("batcher close", exc)
        try:
            self.export_captures()
        except Exception as exc:  # noqa: BLE001
            self._log_error("final export", exc)


def json_dumps(obj: Any) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

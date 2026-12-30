"""Configuration, read from one JSON file written at boot (no secrets in it)."""

from __future__ import annotations

import json
import os
import re
from typing import Any

from .cygne_access import ACCOUNT_RE, REGION_RE, TARGET_RE
from .persona import SEED_RE

_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
SENSOR_ID_RE = re.compile(r"^cn-[a-z0-9]{8}-s[0-9]{2}$")
DESTINATIONS = ("regional", "central", "both", "none")


class ConfigError(ValueError):
    pass


class Config:
    def __init__(self, data: dict[str, Any]) -> None:
        g = data.get
        self.site_name: str = str(g("site_name", "") or "")[:64]  # empty = the persona's own
        self.server_header: str = re.sub(r"[^\x20-\x7e]", "", str(g("server_header", "") or ""))[:64]
        self.target: str = g("target", "honeypot")
        self.env: str = str(g("env", "prod"))[:64]
        self.account_id: str = str(g("account_id", ""))
        self.region: str = str(g("region", ""))
        self.instance_id: str = str(g("instance_id", "local"))[:64]
        self.bind: str = g("bind", "0.0.0.0")  # nosec B104 - a honeypot listens for everyone
        self.http_port: int = int(g("http_port", 80))
        self.https_port: int = int(g("https_port", 443))
        self.tls_cert: str | None = g("tls_cert")
        self.tls_key: str | None = g("tls_key")
        self.db_path: str = g("db_path", "/var/lib/honeypot/captures.db")
        self.credential_path: str = g("credential_path", "/var/lib/honeypot/credential.json")
        # Random per install; everything a visitor sees is generated from it.
        self.persona_seed: str = str(g("persona_seed", ""))
        # HMAC key of masked passwords; made on first start, never exported.
        self.mask_key_path: str = g("mask_key_path", "") or os.path.join(
            os.path.dirname(os.path.abspath(self.db_path)), "mask.key")
        self.sensor_id: str = str(g("sensor_id", "") or "")
        self.release_sha256: str = str(g("release_sha256", "") or "")
        # Dynamic checks: read selftest/ and write status/ in the bucket.
        self.selftest_enabled: bool = g("selftest_enabled", False) is True
        self.log_destination: str = g("log_destination", "regional")
        self.regional_bucket: str = g("regional_bucket", "")
        self.central_account_id: str = str(g("central_account_id", ""))
        self.central_region: str = str(g("central_region", ""))
        self.sink: str = g("sink", "s3")  # s3, or local for development
        self.local_dir: str = g("local_dir", "local-run/out")
        self.batch_interval: float = float(g("batch_interval", 60))
        self.export_interval: float = float(g("export_interval", 300))
        self.max_db_age_days: float = float(g("max_db_age_days", 30))
        self.max_db_rows: int = int(g("max_db_rows", 500000))
        self.max_connections: int = int(g("max_connections", 128))
        # Offline location databases (DB-IP Lite MMDB); empty = no lookups.
        self.geo_city_db: str = str(g("geo_city_db", "") or "")
        self.geo_asn_db: str = str(g("geo_asn_db", "") or "")
        # True when the stack has the AbuseIPDB lookup function.
        intel = g("intel_enabled", False)
        self.intel_enabled: bool = intel if isinstance(intel, bool) else str(intel).lower() == "true"
        self.validate()

    def validate(self) -> None:
        if not TARGET_RE.match(self.target or ""):
            raise ConfigError("target must match " + TARGET_RE.pattern)
        if not ACCOUNT_RE.match(self.account_id):
            raise ConfigError("account_id must be 12 digits")
        if not REGION_RE.match(self.region):
            raise ConfigError("region is required")
        if self.log_destination not in DESTINATIONS:
            raise ConfigError("log_destination must be one of " + ", ".join(DESTINATIONS))
        if self.sink not in ("s3", "local"):
            raise ConfigError("sink must be s3 or local")
        if self.sink == "s3" and not _BUCKET_RE.match(self.regional_bucket):
            raise ConfigError("regional_bucket is required")
        if self.log_destination in ("central", "both"):
            if not ACCOUNT_RE.match(self.central_account_id):
                raise ConfigError("central_account_id must be 12 digits")
            if not REGION_RE.match(self.central_region):
                raise ConfigError("central_region is required")
        if not SEED_RE.match(self.persona_seed):
            raise ConfigError("persona_seed must be 8 to 64 letters and digits")
        if self.sensor_id and not SENSOR_ID_RE.match(self.sensor_id):
            raise ConfigError("sensor_id must look like cn-7f3k9q2m-s01")
        if self.release_sha256 and not re.match(r"^[a-f0-9]{64}$", self.release_sha256):
            raise ConfigError("release_sha256 must be 64 hex digits")
        if not 60 <= self.batch_interval <= 300:
            raise ConfigError("batch_interval must be 60 to 300")
        if not 1 <= self.max_connections <= 1024:
            raise ConfigError("max_connections out of range")

    @classmethod
    def load(cls, path: str) -> Config:
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

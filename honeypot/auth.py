"""Operator authentication: input checks, argon2id, CSRF, lockout, sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qsl

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")
PASSWORD_MAX = 120
PASSWORD_ALPHABET_RE = re.compile(r"^[\x21-\x7e]{1,120}$")
CSRF_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
LOGIN_BODY_MAX = 1024
LOGIN_FIELDS = ("username", "password", "csrf")

MIN_MEMORY_KIB = 65536
MIN_TIME_COST = 3

IP_WINDOW_S = 15 * 60
IP_MAX_FAILURES = 5
USER_WINDOW_S = 60 * 60
USER_MAX_FAILURES = 10
LOCK_S = 60 * 60

SESSION_IDLE_S = 30 * 60
SESSION_ABSOLUTE_S = 8 * 60 * 60

PRE_COOKIE = "__Host-pre"
SESSION_COOKIE = "__Host-sid"

_HASH_PARAMS_RE = re.compile(r"^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")


class CredentialError(ValueError):
    pass


def check_hash_strength(encoded: str) -> None:
    m = _HASH_PARAMS_RE.match(encoded or "")
    if not m:
        raise CredentialError("hash must be an argon2id v19 encoded hash")
    mem, tcost, _p = (int(x) for x in m.groups())
    if mem < MIN_MEMORY_KIB or tcost < MIN_TIME_COST:
        raise CredentialError("argon2id parameters weaker than m=65536, t=3")


def load_credential(path: str) -> Tuple[str, str]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    username = data.get("username", "")
    encoded = data.get("hash", "")
    if not USERNAME_RE.match(username):
        raise CredentialError("credential username fails the username policy")
    check_hash_strength(encoded)
    return username, encoded


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def new_token() -> str:
    """43 characters of base64url (32 random bytes)."""
    return b64url(secrets.token_bytes(32))


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def parse_login_body(body: bytes, content_type: Optional[str]) -> Optional[Dict[str, str]]:
    """Strictly parse the login form. None for anything unexpected."""
    if (content_type or "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
        return None
    if len(body) > LOGIN_BODY_MAX:
        return None
    try:
        text = body.decode("ascii")
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=True,
                          encoding="utf-8", errors="strict", max_num_fields=len(LOGIN_FIELDS))
    except (UnicodeDecodeError, ValueError):
        return None
    names = [k for k, _ in pairs]
    if sorted(names) != sorted(LOGIN_FIELDS):
        return None
    fields = dict(pairs)
    if not USERNAME_RE.match(fields["username"]):
        return None
    if not PASSWORD_ALPHABET_RE.match(fields["password"]):
        return None
    if not CSRF_RE.match(fields["csrf"]):
        return None
    return fields


def safe_username(value: Optional[str]) -> Optional[str]:
    """An attempted username fit for logs, or None."""
    if value and re.match(r"^[A-Za-z0-9@._+-]{1,64}$", value):
        return value
    return None


class OperatorAuth:
    def __init__(self, store, username: str, encoded_hash: str,
                 csrf_key: Optional[bytes] = None, clock=time.time) -> None:
        check_hash_strength(encoded_hash)
        self.store = store
        self.username = username
        self.encoded_hash = encoded_hash
        self.csrf_key = csrf_key or secrets.token_bytes(32)
        self.clock = clock
        self.hasher = PasswordHasher(type=Type.ID)
        # One argon2 verification at a time: 64 MiB each on a 1 GiB host.
        self._verify_slot = threading.BoundedSemaphore(1)

    # -- CSRF -----------------------------------------------------------------
    def csrf_for(self, pre_cookie: str) -> str:
        return b64url(hmac.new(self.csrf_key, b"csrf:" + pre_cookie.encode("ascii"),
                               hashlib.sha256).digest())

    def csrf_ok(self, pre_cookie: Optional[str], token: Optional[str]) -> bool:
        if not pre_cookie or not token or not COOKIE_VALUE_RE.match(pre_cookie):
            return False
        return hmac.compare_digest(self.csrf_for(pre_cookie), token)

    # -- lockout ----------------------------------------------------------------
    def locked(self, ip: str) -> bool:
        now = self.clock()
        return (self.store.locked_until("ip", ip) > now
                or self.store.locked_until("user", self.username) > now)

    def _fail(self, ip: str, username_matched: bool) -> None:
        now = self.clock()
        self.store.record_failure("ip", ip, now)
        if self.store.failures_since("ip", ip, now - IP_WINDOW_S) >= IP_MAX_FAILURES:
            self.store.lock("ip", ip, now + LOCK_S)
        if username_matched:
            self.store.record_failure("user", self.username, now)
            if self.store.failures_since("user", self.username, now - USER_WINDOW_S) >= USER_MAX_FAILURES:
                self.store.lock("user", self.username, now + LOCK_S)

    # -- the check ------------------------------------------------------------
    def attempt(self, ip: str, username: str, password: str) -> str:
        """'ok', 'failed', 'locked' or 'busy'. Inputs must already have passed
        parse_login_body."""
        if self.locked(ip):
            return "locked"
        if not self._verify_slot.acquire(blocking=False):
            return "busy"
        try:
            user_ok = hmac.compare_digest(username.encode("ascii"), self.username.encode("ascii"))
            try:
                # Always run the expensive check, whatever the username.
                pw_ok = self.hasher.verify(self.encoded_hash, password)
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                pw_ok = False
        finally:
            self._verify_slot.release()
        if user_ok and pw_ok:
            self.store.clear_failures("ip", ip)
            return "ok"
        self._fail(ip, user_ok)
        return "failed"

    def record_failed_form(self, ip: str) -> None:
        """A malformed or CSRF-failed submission counts against the IP."""
        if not self.locked(ip):
            self._fail(ip, False)

    # -- sessions -------------------------------------------------------------
    def new_session(self, ip: str) -> str:
        token = new_token()
        self.store.add_session(token_hash(token), ip, self.clock())
        return token

    def session_valid(self, token: Optional[str], ip: str) -> Optional[str]:
        """The token's hash if the session is valid for this IP."""
        if not token or not COOKIE_VALUE_RE.match(token):
            return None
        now = self.clock()
        th = token_hash(token)
        row = self.store.get_session(th)
        if not row:
            return None
        if (row["src_ip"] != ip or now - row["last_seen"] > SESSION_IDLE_S
                or now - row["created"] > SESSION_ABSOLUTE_S):
            self.store.delete_session(th)
            return None
        self.store.touch_session(th, now)
        return th

    def end_session(self, th: str) -> None:
        self.store.delete_session(th)

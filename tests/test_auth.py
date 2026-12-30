from __future__ import annotations

import json
from urllib.parse import urlencode

import pytest
from argon2 import PasswordHasher

from honeypot import auth
from honeypot.store import Store
from scripts import make_credential

FORM = "application/x-www-form-urlencoded"
CSRF = "A" * 43


def body(**fields) -> bytes:
    return urlencode(fields).encode("ascii")


class Clock:
    def __init__(self, t=1765000000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def op(operator_secret):
    clock = Clock()
    a = auth.OperatorAuth(Store(":memory:"), operator_secret["username"], operator_secret["hash"],
                          clock=clock)
    a.test_clock = clock
    return a


# -- generated credential --------------------------------------------------------

def test_generated_password_shape():
    pw = make_credential.generate_password()
    assert len(pw) == 120 == auth.PASSWORD_MAX
    assert auth.PASSWORD_ALPHABET_RE.match(pw)
    assert len({make_credential.generate_password() for _ in range(5)}) == 5


def test_generated_hash_is_strong(operator_secret):
    h = operator_secret["hash"]
    assert h.startswith("$argon2id$v=19$m=65536,t=3,p=1$")
    auth.check_hash_strength(h)


def test_make_credential_writes_no_password(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(make_credential, "_is_terminal", lambda stream: True)
    out = tmp_path / "cred.json"
    make_credential.main(["--out", str(out), "--username", "op-test"])
    data = json.loads(out.read_text())
    assert set(data) == {"username", "hash"} and data["username"] == "op-test"
    err = capsys.readouterr().err
    password = err.split("password: ")[1].split()[0]
    assert len(password) == 120 and password not in out.read_text()
    assert PasswordHasher().verify(data["hash"], password)
    with pytest.raises(FileExistsError):
        make_credential.main(["--out", str(out)])


@pytest.mark.parametrize("encoded", [
    "", "plaintext", "$argon2i$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
    "$argon2id$v=19$m=4096,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
    "$argon2id$v=19$m=65536,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
])
def test_weak_or_foreign_hashes_are_refused(encoded):
    with pytest.raises(auth.CredentialError):
        auth.check_hash_strength(encoded)


def test_load_credential(tmp_path, operator_secret):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"username": "op-tester", "hash": operator_secret["hash"]}))
    assert auth.load_credential(str(p)) == ("op-tester", operator_secret["hash"])
    p.write_text(json.dumps({"username": "Bad User", "hash": operator_secret["hash"]}))
    with pytest.raises(auth.CredentialError):
        auth.load_credential(str(p))


# -- input sanitisation ------------------------------------------------------------

def test_120_character_password_accepted_by_the_parser(operator_secret):
    f = auth.parse_login_body(body(username="op-tester", password=operator_secret["password"],
                                   csrf=CSRF), FORM)
    assert f and f["password"] == operator_secret["password"]


@pytest.mark.parametrize("pw", ["x" * 16, "x" * 17, "x" * 64, "x" * 120, "!~#%a1"])
def test_lengths_up_to_120_accepted(pw):
    assert auth.parse_login_body(body(username="op-tester", password=pw, csrf=CSRF), FORM)


@pytest.mark.parametrize("fields,ctype", [
    ({"username": "op-tester", "password": "x" * 121, "csrf": CSRF}, FORM),   # too long
    ({"username": "op-tester", "password": "", "csrf": CSRF}, FORM),          # empty
    ({"username": "op-tester", "password": "has space", "csrf": CSRF}, FORM),
    ({"username": "op-tester", "password": "tab\there", "csrf": CSRF}, FORM),
    ({"username": "op-tester", "password": "café", "csrf": CSRF}, FORM),  # non-ASCII
    ({"username": "Op-Tester", "password": "x", "csrf": CSRF}, FORM),         # upper case
    ({"username": "ab", "password": "x", "csrf": CSRF}, FORM),                # too short
    ({"username": "a" * 33, "password": "x", "csrf": CSRF}, FORM),            # too long
    ({"username": "op tester", "password": "x", "csrf": CSRF}, FORM),
    ({"username": "op'--", "password": "x", "csrf": CSRF}, FORM),
    ({"username": "op-tester", "password": "x", "csrf": "short"}, FORM),
    ({"username": "op-tester", "password": "x", "csrf": CSRF, "extra": "1"}, FORM),
    ({"username": "op-tester", "password": "x"}, FORM),
    ({"username": "op-tester", "password": "x", "csrf": CSRF}, "application/json"),
    ({"username": "op-tester", "password": "x", "csrf": CSRF}, None),
])
def test_bad_forms_rejected(fields, ctype):
    assert auth.parse_login_body(body(**fields), ctype) is None


def test_duplicate_and_oversized_and_binary_bodies_rejected():
    dup = b"username=op-tester&username=op-x&password=x&csrf=" + CSRF.encode()
    assert auth.parse_login_body(dup, FORM) is None
    big = body(username="op-tester", password="x" * 120, csrf=CSRF) + b"&" + b"a" * 1024
    assert auth.parse_login_body(big, FORM) is None
    assert auth.parse_login_body(b"\xff\xfe=1", FORM) is None
    assert auth.parse_login_body(b"username=op-tester&password=%FF&csrf=" + CSRF.encode(), FORM) is None
    assert auth.parse_login_body(b"no-equals-sign", FORM) is None


def test_safe_username():
    assert auth.safe_username("admin") == "admin"
    assert auth.safe_username("a@b.example") == "a@b.example"
    assert auth.safe_username("<script>") is None
    assert auth.safe_username("x" * 65) is None
    assert auth.safe_username("") is None


# -- verification, lockout, rate limit -------------------------------------------------

def test_correct_credential(op, operator_secret):
    assert op.attempt("198.51.100.1", "op-tester", operator_secret["password"]) == "ok"


def test_wrong_password_and_wrong_user(op, operator_secret):
    assert op.attempt("198.51.100.1", "op-tester", operator_secret["password"][:16]) == "failed"
    assert (
        op.attempt(
            "198.51.100.1",
            "op-tester",
            operator_secret["password"][:-1] + ("~" if operator_secret["password"][-1] != "~" else "!"),
        )
        == "failed"
    )
    assert op.attempt("198.51.100.1", "admin", operator_secret["password"]) == "failed"


def test_verification_runs_even_for_unknown_user(op, operator_secret, monkeypatch):
    calls = []
    real = op.hasher

    class Spy:
        def verify(self, h, p):
            calls.append(1)
            return real.verify(h, p)

    monkeypatch.setattr(op, "hasher", Spy())
    op.attempt("198.51.100.2", "nobody", "whatever")
    assert calls == [1]


def test_ip_lockout_after_five_failures(op, operator_secret):
    ip = "203.0.113.50"
    for _ in range(auth.IP_MAX_FAILURES):
        assert op.attempt(ip, "nobody", "guess") == "failed"
    assert op.attempt(ip, "op-tester", operator_secret["password"]) == "locked"
    # another IP is unaffected (unknown usernames do not lock the account)
    assert op.attempt("203.0.113.51", "op-tester", operator_secret["password"]) == "ok"
    op.test_clock.t += auth.LOCK_S + 1
    assert op.attempt(ip, "op-tester", operator_secret["password"]) == "ok"


def test_user_lockout_only_with_the_real_username(op, operator_secret):
    for i in range(auth.USER_MAX_FAILURES):
        assert op.attempt(f"192.0.2.{i}", "op-tester", "wrong") == "failed"
    assert op.attempt("192.0.2.200", "op-tester", operator_secret["password"]) == "locked"
    op.test_clock.t += auth.LOCK_S + 1
    assert op.attempt("192.0.2.200", "op-tester", operator_secret["password"]) == "ok"


def test_failures_outside_the_window_do_not_lock(op, operator_secret):
    ip = "203.0.113.60"
    for _ in range(auth.IP_MAX_FAILURES - 1):
        op.attempt(ip, "nobody", "guess")
    op.test_clock.t += auth.IP_WINDOW_S + 1
    op.attempt(ip, "nobody", "guess")
    assert op.attempt(ip, "op-tester", operator_secret["password"]) == "ok"


def test_malformed_forms_count_towards_lockout(op, operator_secret):
    ip = "203.0.113.70"
    for _ in range(auth.IP_MAX_FAILURES):
        op.record_failed_form(ip)
    assert op.attempt(ip, "op-tester", operator_secret["password"]) == "locked"


def test_only_one_verification_at_a_time(op, operator_secret):
    assert op._verify_slot.acquire(blocking=False)
    try:
        assert op.attempt("203.0.113.80", "op-tester", operator_secret["password"]) == "busy"
    finally:
        op._verify_slot.release()


def test_lockout_survives_restart(tmp_path, operator_secret):
    db = str(tmp_path / "s.db")
    clock = Clock()
    a = auth.OperatorAuth(Store(db), "op-tester", operator_secret["hash"], clock=clock)
    for _ in range(auth.IP_MAX_FAILURES):
        a.record_failed_form("203.0.113.90")
    b = auth.OperatorAuth(Store(db), "op-tester", operator_secret["hash"], clock=clock)
    assert b.locked("203.0.113.90")


# -- CSRF and sessions --------------------------------------------------------------

def test_csrf_binding(op):
    pre = auth.new_token()
    tok = op.csrf_for(pre)
    assert op.csrf_ok(pre, tok)
    assert not op.csrf_ok(auth.new_token(), tok)
    assert not op.csrf_ok(pre, auth.new_token())
    assert not op.csrf_ok(None, tok) and not op.csrf_ok(pre, None)
    assert not op.csrf_ok("bad cookie", tok)
    other = auth.OperatorAuth(op.store, "op-tester", op.encoded_hash)  # new per-boot key
    assert not other.csrf_ok(pre, tok)


def test_sessions_are_ip_bound_and_expire(op):
    tok = op.new_session("198.51.100.7")
    th = op.session_valid(tok, "198.51.100.7")
    assert th == auth.token_hash(tok)
    assert op.store.get_session(tok) is None  # only the hash is stored
    assert op.session_valid(tok, "198.51.100.8") is None  # other IP kills it
    assert op.session_valid(tok, "198.51.100.7") is None
    tok = op.new_session("198.51.100.7")
    op.test_clock.t += auth.SESSION_IDLE_S + 1
    assert op.session_valid(tok, "198.51.100.7") is None
    tok = op.new_session("198.51.100.7")
    for _ in range(int(auth.SESSION_ABSOLUTE_S / (auth.SESSION_IDLE_S - 60)) + 1):
        op.test_clock.t += auth.SESSION_IDLE_S - 60
        op.session_valid(tok, "198.51.100.7")
    assert op.session_valid(tok, "198.51.100.7") is None
    assert op.session_valid("not-a-token", "198.51.100.7") is None


def test_password_is_not_printed_when_stderr_is_not_a_terminal(tmp_path, capsys):
    out = tmp_path / "credential.json"
    with pytest.raises(SystemExit):
        make_credential.main(["--out", str(out)])
    assert "--password-file" in capsys.readouterr().err
    assert not out.exists()


def test_password_file_works_without_a_terminal(tmp_path, capsys):
    out, pw = tmp_path / "credential.json", tmp_path / "pw.txt"
    assert make_credential.main(["--out", str(out), "--password-file", str(pw)]) == 0
    password = pw.read_text(encoding="utf-8").split("password: ")[1].strip()
    assert len(password) == make_credential.PASSWORD_LENGTH
    assert password not in capsys.readouterr().err

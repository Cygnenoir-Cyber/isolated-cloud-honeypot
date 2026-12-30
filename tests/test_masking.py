"""Masking: no captured password survives, in any place or encoding."""

from __future__ import annotations

import base64
import gzip
import json
from urllib.parse import quote, urlencode

import pytest

from honeypot.masking import MASK_RE, Masker, mask_username, sensitive

PW = "S3cr3t-Zebra!42"
M = Masker(b"k" * 32)


def req(path="/x", query="", headers=(), body=b"", ctype=None):
    hs = [list(h) for h in headers]
    if ctype:
        hs.append(["Content-Type", ctype])
    return M.request(path=path, query=query, headers=hs, body=body)


def blob(r):
    return " ".join([r.path, r.query, json.dumps(r.headers), r.body.decode("latin-1")])


def gone(r, pw=PW):
    text = blob(r)
    for form in (pw, quote(pw), quote(pw, safe=""), base64.b64encode(pw.encode()).decode().rstrip("=")):
        assert form not in text, (form, text)
    return text


@pytest.mark.parametrize("name", ["password", "user_pass", "pass1", "j_password", "newPassword", "X-Api-Key",
                                  "access_token", "PHPSESSID", "client_secret", "key", "pwd", "senha",
                                  "user[password]", "authorization"])
def test_sensitive_names(name):
    assert sensitive(name)


@pytest.mark.parametrize("name", ["user", "keyword", "compass", "page", "monkey", "q", "cmd", "passenger", "Host"])
def test_ordinary_names(name):
    assert not sensitive(name)


def test_token_keeps_length_and_is_keyed():
    t = M.token("hunter22")
    assert MASK_RE.fullmatch(t) and t.split(":")[1] == "8"
    assert t == M.token("hunter22") != M.token("hunter23")
    assert t != Masker(b"z" * 32).token("hunter22")


def test_basic_login_keeps_the_user():
    cred = base64.b64encode(("admin:" + PW).encode()).decode()
    r = req(headers=[["Authorization", "Basic " + cred]])
    text = gone(r)
    assert cred not in text and "admin:masked:" in text


@pytest.mark.parametrize("value", ["Bearer " + PW, "Digest username=\"a\", response=\"" + PW + "\"", PW,
                                   "Basic !!" + PW])
def test_other_authorization_values(value):
    gone(req(headers=[["authorization", value]]))


def test_query_forms():
    for q in ("password=" + quote(PW), "a=1&p%61ssword=" + quote(PW, safe="") + "&b=2",
              "next=" + quote("http://h/?password=" + quote(PW, safe=""), safe=""),
              "u=" + quote("http://bob:" + PW + "@h/", safe="")):
        text = gone(req(query=q))
        assert "masked" in text
    assert req(query="a=1&b=%2e%2e/etc&c").query == "a=1&b=%2e%2e/etc&c"  # evidence untouched


@pytest.mark.parametrize("ctype", ["application/x-www-form-urlencoded", None, "text/plain", "application/json"])
def test_form_body_whatever_the_type_says(ctype):
    r = req(body=urlencode({"log": "admin", "pwd": PW}).encode(), ctype=ctype)
    assert "log=admin" in gone(r)


@pytest.mark.parametrize("doc", [
    {"username": "a", "password": PW}, {"user": {"credentials": {"pw": PW}}}, [{"name": "password", "value": PW}],
    {"query": 'mutation { login(user: "a", password: "' + PW + '") { id } }'}, {"password": [PW]},
    {"data": json.dumps({"password": PW})},
])
def test_json_bodies(doc):
    raw = json.dumps(doc).encode()
    gone(req(body=raw, ctype="application/json"))
    gone(req(body=raw))
    gone(req(body=raw[:-1], ctype="application/json"))  # cut short, so not valid JSON
    gone(req(body=raw.decode().encode("utf-16"), ctype="application/json"))


def test_json_duplicate_keys_and_numbers():
    gone(req(body=(f'{{"password":"{PW}","password":null}}').encode()))
    r = req(body=b'{"pin": 90817263, "page": 7}')
    assert b"90817263" not in r.body and b"7" in r.body


def test_multipart_xml_and_raw_text():
    b = "XyZ"
    mp = (f'--{b}\r\nContent-Disposition: form-data; name="user"\r\n\r\nroot\r\n--{b}\r\n'
          f'Content-Disposition: form-data; name="password"\r\n\r\n{PW}\r\n--{b}--\r\n').encode()
    assert "root" in gone(req(body=mp, ctype="multipart/form-data; boundary=" + b))
    gone(req(body=mp))
    gone(req(body=f"<login><user>root</user><Password>{PW}</Password></login>".encode()))
    gone(req(body=f"<a><password><![CDATA[{PW}]]></password></a>".encode()))
    gone(req(body=f"USER root\r\nPASS {PW}\r\n".encode()))
    gone(req(body=f"curl -u root:{PW} http://h/ ; mysql --password={PW}".encode()))


def test_xmlrpc_positional_password():
    one = (f"<methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>admin</string></value>"
           f"</param><param><value><string>{PW}</string></value></param></params></methodCall>")
    text = gone(req(path="/xmlrpc.php", body=one.encode(), ctype="text/xml"))
    assert "wp.getUsersBlogs" in text and "admin" in text
    many = (
        "<methodCall><methodName>system.multicall</methodName><params><param><value><array><data>"
        + "".join(
            f"<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>"
            f"<member><name>params</name><value><array><data><value><array><data><value><string>admin</string>"
            f"</value><value><string>{p}</string></value></data></array></value></data></array></value>"
            f"</member></struct></value>"
            for p in (PW, "other.guess")
        )
        + "</data></array></value></param></params></methodCall>"
    )
    assert "other.guess" not in gone(req(body=many.encode()))


def test_compressed_body_is_opened_first():
    raw = ("password=" + quote(PW)).encode()
    r = req(headers=[["Content-Encoding", "gzip"]], body=gzip.compress(raw))
    gone(r)
    assert b"masked" in r.body
    r = req(headers=[["Content-Encoding", "br"]], body=b"\x0b\x02\x80" + PW.encode())
    assert r.body == b""  # cannot be opened here, so it is not kept


def test_a_secret_seen_once_is_removed_everywhere():
    r = req(path="/try/" + PW, headers=[["X-Note", "sent " + PW], ["Referer", "http://h/?token=abc123def"]],
            body=("password=" + quote(PW)).encode())
    assert "abc123def" not in gone(r)


def test_cookies():
    r = req(headers=[["Cookie", "theme=dark; PHPSESSID=0123456789abcdef; x=" + "Q" * 24]])
    v = r.headers[0][1]
    assert "theme=dark" in v and "0123456789abcdef" not in v and "Q" * 24 not in v
    r = req(headers=[["Cookie", "SESSID=/../../../opt/x`id`"]])
    assert "/../../../opt/x`id`" in r.headers[0][1]  # an exploit, not a session


def test_usernames_and_emails():
    assert mask_username("admin") == "admin"
    assert mask_username("jane.doe@corp.example") == "*@corp.example"
    for r in (req(body=b"email=jane.doe%40corp.example&password=x1"),
              req(body=b'{"username":"jane.doe@corp.example"}'),
              req(headers=[["Authorization", "Basic " + base64.b64encode(b"jane.doe@corp.example:x").decode()]])):
        assert "jane.doe" not in blob(r) and "corp.example" in blob(r)
    note = b"pay to recover@ransom.example"
    assert req(body=note).body == note  # the attacker's own contact stays


def test_body_hash_covers_the_masked_body():
    import hashlib
    r = req(body=b"password=abc")
    assert r.body_sha256 == hashlib.sha256(r.body).hexdigest() != hashlib.sha256(b"password=abc").hexdigest()


def test_binary_and_plain_bodies_are_untouched():
    for b in (bytes(range(256)), b"", b"id;uname -a", b'{"a": 1,  "b":[2]}'):
        assert req(body=b).body == b


def test_old_rows_are_masked_and_masked_rows_are_stable():
    row = {"path": "/a", "query": "password=" + quote(PW), "attempted_user": "x@y.example",
           "headers_json": json.dumps([["Authorization", "Bearer " + PW]]), "body_sample": b"pwd=" + PW.encode(),
           "body_read": 4 + len(PW), "body_sha256": "00", "user_agent": "ua", "host": "h"}
    one = M.row(row)
    assert PW not in repr(one) and one["attempted_user"] == "*@y.example" and one["body_sha256"] != "00"
    assert Masker(b"q" * 32).row(one) == one  # a second pass, with another key, changes nothing
    assert row["query"].startswith("password=S3")  # the input is not modified


def test_large_hostile_input_is_fast():
    import time
    t = time.time()
    for b in (b"password" * 8000, b"<" * 64000, b'"' * 64000, b"a=" * 32000, b"[" * 64000, b"name=" + b"\\" * 60000,
              b"://" * 20000, b"pass:'" * 10000):
        req(body=b, query=b[:4096].decode())
    assert time.time() - t < 8

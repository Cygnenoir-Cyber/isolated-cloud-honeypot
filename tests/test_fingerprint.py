from __future__ import annotations

import hashlib
import re
import ssl
import struct

import pytest

from honeypot import fingerprint as fp


def client_hello(sni="decoy.example", alpn=("h2", "http/1.1")) -> bytes:
    """A real ClientHello produced by Python's ssl module, no network."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=sni)
    with pytest.raises(ssl.SSLWantReadError):
        obj.do_handshake()
    return out.read()


def build_hello(ciphers, exts, legacy=0x0303) -> bytes:
    """Hand-built ClientHello from (type, data) extensions."""
    body = struct.pack(">H", legacy) + b"\x00" * 32 + b"\x00"
    body += struct.pack(">H", 2 * len(ciphers)) + b"".join(struct.pack(">H", c) for c in ciphers)
    body += b"\x01\x00"
    ext = b"".join(struct.pack(">HH", t, len(d)) + d for t, d in exts)
    body += struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def test_python_client_hello_parses():
    data = client_hello()
    ch = fp.parse_client_hello(data)
    assert ch is not None
    assert ch.sni == "decoy.example"
    assert ch.alpn == [b"h2", b"http/1.1"]
    assert ch.ciphers and 0x1301 in ch.ciphers
    assert 0x0304 in ch.versions
    s = fp.tls_summary(data)
    assert re.match(r"^t13d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}$", s["ja4"]), s["ja4"]
    assert re.match(r"^[0-9a-f]{32}$", s["ja3_hash"])
    assert s["ja3"].startswith("771,")
    assert s["sni"] == "decoy.example" and s["alpn"] == "h2,http/1.1"


def test_no_sni_and_no_alpn_mark_ip_scanners():
    s = fp.tls_summary(client_hello(sni=None, alpn=None))
    assert s["ja4"].startswith("t13i") and s["ja4"][8:10] == "00"
    assert s["sni"] is None


def test_hand_built_vector_ja3_ja4():
    grease = 0x0A0A
    sni_name = b"example.com"
    sni = struct.pack(">HBH", len(sni_name) + 3, 0, len(sni_name)) + sni_name
    groups = struct.pack(">H", 6) + struct.pack(">HHH", grease, 0x001D, 0x0017)
    points = b"\x01\x00"
    sigs = struct.pack(">H", 4) + struct.pack(">HH", 0x0403, 0x0804)
    alpn = struct.pack(">H", 3) + b"\x02h2"
    versions = b"\x04" + struct.pack(">HH", grease, 0x0304)
    exts = [(grease, b""), (0x0000, sni), (0x000A, groups), (0x000B, points), (0x000D, sigs),
            (0x0010, alpn), (0x002B, versions)]
    data = build_hello([grease, 0x1301, 0xC02B], exts)
    ch = fp.parse_client_hello(data)
    j3, j3h = fp.ja3(ch)
    assert j3 == "771,4865-49195,0-10-11-13-16-43,29-23,0"
    assert j3h == hashlib.md5(j3.encode(), usedforsecurity=False).hexdigest()
    ja4 = fp.ja4(ch)
    b = hashlib.sha256(b"1301,c02b").hexdigest()[:12]
    c = hashlib.sha256(b"000a,000b,000d,002b_0403,0804").hexdigest()[:12]
    assert ja4 == f"t13d0206h2_{b}_{c}"


def test_malformed_input_never_raises():
    good = client_hello()
    for cut in range(0, len(good), 7):
        fp.parse_client_hello(good[:cut])
    assert fp.parse_client_hello(b"GET / HTTP/1.1\r\n\r\n") is None
    assert fp.tls_summary(b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00") == {}
    assert fp.tls_record_complete(b"GET") is None
    assert fp.tls_record_complete(b"\x16\x03") == 5
    assert fp.tls_record_complete(b"\x16\x03\x01\x01\x00") == 261


def test_grease():
    assert fp.is_grease(0x0A0A) and fp.is_grease(0xFAFA)
    assert not fp.is_grease(0x0A1A) and not fp.is_grease(0x1301)


@pytest.mark.parametrize(
    "ua,cls,fam",
    [
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            "ai_crawler",
            "gptbot",
        ),
        ("Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "ai_crawler", "claudebot"),
        ("Mozilla/5.0 (compatible) Claude-User/1.0", "ai_agent", "claude-user"),
        ("Mozilla/5.0 (compatible; PerplexityBot/1.0)", "ai_crawler", "perplexitybot"),
        (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/120.0 Safari/537.36",
            "automation",
            "headless-chrome",
        ),
        (
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0 Safari/537.36"),
            "browser",
            "chrome",
        ),
        ("Mozilla/5.0 zgrab/0.x", "scanner", "zgrab"),
        ("Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", "scanner", "nuclei"),
        ("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)", "scanner", "censys"),
        ("curl/8.5.0", "script", "curl"),
        ("python-requests/2.32.3", "script", "python-requests"),
        ("Go-http-client/1.1", "script", "go-http-client"),
        (None, "none", "none"),
        ("SomethingNew/1.0", "unknown", "unknown"),
    ],
)
def test_user_agent_classes(ua, cls, fam):
    assert fp.classify_user_agent(ua) == (cls, fam)


def test_client_kind_mapping():
    assert fp.client_kind("browser") == "browser"
    assert fp.client_kind("script") == "cli" and fp.client_kind("scanner") == "cli"
    assert fp.client_kind("ai_crawler") is None


@pytest.mark.parametrize("host,kind", [
    (None, "none"), ("", "none"), ("203.0.113.5", "ip"), ("203.0.113.5:443", "ip"),
    ("[2001:db8::1]:8443", "ip"), ("example.com", "name"), ("example.com:80", "name"),
])
def test_host_kind(host, kind):
    assert fp.host_kind(host) == kind


def test_header_order_hash_is_order_sensitive():
    assert fp.header_order_hash(["Host", "Accept"]) != fp.header_order_hash(["Accept", "Host"])
    assert fp.header_order_hash(["host"]) != fp.header_order_hash(["Host"])

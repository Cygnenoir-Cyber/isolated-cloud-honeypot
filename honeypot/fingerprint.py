"""Client fingerprint signals that need no outbound call.

* TLS ClientHello parsing (peeked before the handshake): JA3, JA4, SNI, ALPN,
  offered versions.
* User-agent class and family from a local pattern list.
* Header order hash and Host shape.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple


def is_grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


class ClientHello:
    def __init__(self) -> None:
        self.legacy_version = 0
        self.ciphers: List[int] = []
        self.extensions: List[int] = []
        self.groups: List[int] = []
        self.point_formats: List[int] = []
        self.sig_algs: List[int] = []
        self.versions: List[int] = []
        self.alpn: List[bytes] = []
        self.sni: Optional[str] = None


def tls_record_complete(data: bytes) -> Optional[int]:
    """Bytes needed for the first TLS record, or None if not a handshake."""
    if len(data) < 1 or data[0] != 0x16:
        return None
    if len(data) < 5:
        return 5
    return 5 + struct.unpack(">H", data[3:5])[0]


def parse_client_hello(data: bytes) -> Optional[ClientHello]:
    """Parse the ClientHello in the first TLS record. None when malformed."""
    try:
        if len(data) < 9 or data[0] != 0x16:
            return None
        rec_len = struct.unpack(">H", data[3:5])[0]
        body = data[5:5 + rec_len]
        if body[0] != 0x01:
            return None
        hs_len = int.from_bytes(body[1:4], "big")
        hs = body[4:4 + hs_len]
        if len(hs) < hs_len:
            return None  # spans several records; not worth reassembling
        ch = ClientHello()
        p = 0
        ch.legacy_version = struct.unpack(">H", hs[p:p + 2])[0]
        p += 2 + 32
        sid_len = hs[p]
        p += 1 + sid_len
        cs_len = struct.unpack(">H", hs[p:p + 2])[0]
        p += 2
        for i in range(0, cs_len, 2):
            ch.ciphers.append(struct.unpack(">H", hs[p + i:p + i + 2])[0])
        p += cs_len
        comp_len = hs[p]
        p += 1 + comp_len
        if p + 2 > len(hs):
            return ch
        ext_total = struct.unpack(">H", hs[p:p + 2])[0]
        p += 2
        end = min(len(hs), p + ext_total)
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", hs[p:p + 4])
            edata = hs[p + 4:p + 4 + elen]
            p += 4 + elen
            ch.extensions.append(etype)
            if etype == 0x0000 and len(edata) >= 5:  # server_name
                name_len = struct.unpack(">H", edata[3:5])[0]
                ch.sni = edata[5:5 + name_len].decode("ascii", "replace")
            elif etype == 0x000A and len(edata) >= 2:  # supported_groups
                n = struct.unpack(">H", edata[:2])[0]
                ch.groups = [struct.unpack(">H", edata[2 + i:4 + i])[0] for i in range(0, n, 2)]
            elif etype == 0x000B and edata:  # ec_point_formats
                ch.point_formats = list(edata[1:1 + edata[0]])
            elif etype == 0x000D and len(edata) >= 2:  # signature_algorithms
                n = struct.unpack(">H", edata[:2])[0]
                ch.sig_algs = [struct.unpack(">H", edata[2 + i:4 + i])[0] for i in range(0, n, 2)]
            elif etype == 0x0010 and len(edata) >= 2:  # ALPN
                q = 2
                while q < len(edata):
                    ln = edata[q]
                    ch.alpn.append(bytes(edata[q + 1:q + 1 + ln]))
                    q += 1 + ln
            elif etype == 0x002B and edata:  # supported_versions
                n = edata[0]
                ch.versions = [struct.unpack(">H", edata[1 + i:3 + i])[0] for i in range(0, n, 2)]
        return ch
    except (IndexError, struct.error):
        return None


def ja3(ch: ClientHello) -> Tuple[str, str]:
    """(JA3 string, md5 hex)."""
    def j(vals: Sequence[int]) -> str:
        return "-".join(str(v) for v in vals if not is_grease(v))
    s = ",".join([str(ch.legacy_version), j(ch.ciphers), j(ch.extensions),
                  j(ch.groups), j(ch.point_formats)])
    return s, hashlib.md5(s.encode("ascii"), usedforsecurity=False).hexdigest()  # noqa: S324 - fingerprint, not security


_JA4_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}


def _alnum(b: int) -> bool:
    return 0x30 <= b <= 0x39 or 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A


def ja4(ch: ClientHello) -> str:
    """JA4 TLS client fingerprint (TCP)."""
    versions = [v for v in ch.versions if not is_grease(v)]
    version = max(versions) if versions else ch.legacy_version
    ciphers = [c for c in ch.ciphers if not is_grease(c)]
    exts = [e for e in ch.extensions if not is_grease(e)]
    if ch.alpn and ch.alpn[0]:
        first = ch.alpn[0]
        if _alnum(first[0]) and _alnum(first[-1]):
            alpn = chr(first[0]) + chr(first[-1])
        else:
            hx = first.hex()
            alpn = hx[0] + hx[-1]
    else:
        alpn = "00"
    a = "t{}{}{:02d}{:02d}{}".format(_JA4_VERSIONS.get(version, "00"),
                                      "d" if ch.sni else "i",
                                      min(len(ciphers), 99), min(len(exts), 99), alpn)

    def h12(s: str) -> str:
        return hashlib.sha256(s.encode("ascii")).hexdigest()[:12]

    b = h12(",".join(sorted("{:04x}".format(c) for c in ciphers))) if ciphers else "0" * 12
    ext_part = ",".join(sorted("{:04x}".format(e) for e in exts if e not in (0x0000, 0x0010)))
    if ch.sig_algs:
        ext_part += "_" + ",".join("{:04x}".format(s) for s in ch.sig_algs)
    c = h12(ext_part) if exts else "0" * 12
    return f"{a}_{b}_{c}"


def tls_summary(data: bytes) -> Dict[str, Any]:
    """Fingerprint fields for a peeked ClientHello (empty dict if none)."""
    ch = parse_client_hello(data)
    if ch is None:
        return {}
    j3s, j3h = ja3(ch)
    return {
        "ja3": j3s[:2048],
        "ja3_hash": j3h,
        "ja4": ja4(ch),
        "sni": (ch.sni or "")[:255] or None,
        "alpn": ",".join(a.decode("ascii", "replace") for a in ch.alpn)[:255] or None,
        "tls_versions": ",".join("{:04x}".format(v) for v in ch.versions if not is_grease(v)) or None,
    }


# ---------------------------------------------------------------------------
# User agent classification: (pattern, family, class). First match wins.
# ---------------------------------------------------------------------------

_UA_RULES: List[Tuple[str, str, str]] = [
    # AI crawlers and AI agents that fetch on a user's behalf
    (r"GPTBot", "gptbot", "ai_crawler"),
    (r"OAI-SearchBot", "oai-searchbot", "ai_crawler"),
    (r"ChatGPT-User", "chatgpt-user", "ai_agent"),
    (r"ChatGPT Agent", "chatgpt-agent", "ai_agent"),
    (r"ClaudeBot", "claudebot", "ai_crawler"),
    (r"Claude-SearchBot", "claude-searchbot", "ai_crawler"),
    (r"Claude-User|claude-web|anthropic-ai", "claude-user", "ai_agent"),
    (r"PerplexityBot", "perplexitybot", "ai_crawler"),
    (r"Perplexity-User", "perplexity-user", "ai_agent"),
    (r"Google-Extended|Google-CloudVertexBot|GoogleOther", "google-ai", "ai_crawler"),
    (r"Applebot-Extended", "applebot-extended", "ai_crawler"),
    (r"Bytespider", "bytespider", "ai_crawler"),
    (r"CCBot", "ccbot", "ai_crawler"),
    (r"meta-externalagent|meta-externalfetcher|FacebookBot", "meta-ai", "ai_crawler"),
    (r"Amazonbot", "amazonbot", "ai_crawler"),
    (r"cohere-ai|cohere-training", "cohere", "ai_crawler"),
    (r"Diffbot", "diffbot", "ai_crawler"),
    (r"YouBot", "youbot", "ai_crawler"),
    (r"MistralAI-User", "mistral-user", "ai_agent"),
    (r"DuckAssistBot", "duckassistbot", "ai_crawler"),
    (r"PetalBot", "petalbot", "ai_crawler"),
    (r"Timpibot|ImagesiftBot|Omgili|img2dataset|Kangaroo Bot|AI2Bot|Ai2Bot", "ai-dataset", "ai_crawler"),
    (r"Firecrawl|FirecrawlAgent", "firecrawl", "ai_agent"),
    (r"Crawl4AI|crawl4ai", "crawl4ai", "ai_agent"),
    (r"browser-use|BrowserUse", "browser-use", "ai_agent"),
    # browser automation: a tool, not evidence of an AI agent
    (r"HeadlessChrome", "headless-chrome", "automation"),
    # scanners
    (r"Nuclei|ProjectDiscovery", "nuclei", "scanner"),
    (r"zgrab", "zgrab", "scanner"),
    (r"masscan", "masscan", "scanner"),
    (r"Nmap|nmap", "nmap", "scanner"),
    (r"sqlmap", "sqlmap", "scanner"),
    (r"Nikto", "nikto", "scanner"),
    (r"gobuster", "gobuster", "scanner"),
    (r"Fuzz Faster U Fool|ffuf", "ffuf", "scanner"),
    (r"feroxbuster", "feroxbuster", "scanner"),
    (r"dirbuster|DirBuster", "dirbuster", "scanner"),
    (r"WPScan", "wpscan", "scanner"),
    (r"CensysInspect|censys", "censys", "scanner"),
    (r"Expanse|Palo Alto", "expanse", "scanner"),
    (r"InternetMeasurement|internet-measurement", "internet-measurement", "scanner"),
    (r"Shodan|shodan", "shodan", "scanner"),
    (r"BinaryEdge", "binaryedge", "scanner"),
    (r"LeakIX|l9explore|l9tcpid", "leakix", "scanner"),
    (r"Odin|odin", "odin", "scanner"),
    (r"ModatScanner|Modat", "modat", "scanner"),
    (r"Hello from Palo Alto|xpanse", "expanse", "scanner"),
    (r"Acunetix|Netsparker|Invicti|Burp|OWASP ZAP|ZAP/", "dast", "scanner"),
    # search engines and ordinary bots
    (r"Googlebot", "googlebot", "crawler"),
    (r"bingbot", "bingbot", "crawler"),
    (r"YandexBot", "yandexbot", "crawler"),
    (r"Baiduspider", "baiduspider", "crawler"),
    (r"AhrefsBot|SemrushBot|MJ12bot|DotBot|DataForSeoBot", "seo-bot", "crawler"),
    # scripting clients
    (r"^curl/", "curl", "script"),
    (r"^Wget", "wget", "script"),
    (r"python-requests", "python-requests", "script"),
    (r"python-httpx|httpx", "httpx", "script"),
    (r"aiohttp", "aiohttp", "script"),
    (r"Python-urllib", "python-urllib", "script"),
    (r"Go-http-client", "go-http-client", "script"),
    (r"okhttp", "okhttp", "script"),
    (r"node-fetch|undici|axios|Node\.js", "node", "script"),
    (r"Java/|Apache-HttpClient", "java", "script"),
    (r"libwww-perl", "perl", "script"),
    (r"PostmanRuntime", "postman", "script"),
    (r"Scrapy", "scrapy", "script"),
    (r"Playwright|Puppeteer|Selenium|PhantomJS", "automation", "automation"),
    # browsers last
    (r"Edg/", "edge", "browser"),
    (r"OPR/|Opera", "opera", "browser"),
    (r"Firefox/", "firefox", "browser"),
    (r"Chrome/", "chrome", "browser"),
    (r"Safari/", "safari", "browser"),
]
_UA_COMPILED = [(re.compile(p), fam, cls) for p, fam, cls in _UA_RULES]


def classify_user_agent(ua: Optional[str]) -> Tuple[str, str]:
    """(class, family). Class is ai_crawler, ai_agent, scanner, crawler,
    script, automation, browser, none or unknown."""
    if not ua:
        return "none", "none"
    for rx, fam, cls in _UA_COMPILED:
        if rx.search(ua):
            return cls, fam
    return "unknown", "unknown"


def client_kind(ua_class: str) -> Optional[str]:
    """cygne client.kind for a UA class (None when unknown)."""
    if ua_class == "browser":
        return "browser"
    if ua_class in ("script", "scanner"):
        return "cli"
    return None


def header_order_hash(names: Sequence[str]) -> str:
    """Short hash of header names in arrival order, original casing."""
    return hashlib.sha256("\n".join(names).encode("utf-8", "replace")).hexdigest()[:16]


def host_kind(host: Optional[str]) -> str:
    """none, ip or name for the Host header."""
    if not host:
        return "none"
    h = host.strip()
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    try:
        ipaddress.ip_address(h)
        return "ip"
    except ValueError:
        return "name"

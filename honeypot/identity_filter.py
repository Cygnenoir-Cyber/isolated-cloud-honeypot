"""Removes everything that names the contributor's sensor from a report.

Reports leave the contributor's account, so a sensor's address, names, AWS
identifiers and bucket must not be in them, in any encoding. Every value is
replaced with the sensor ID. leaks() then decodes what is left and looks
again: a report line that still holds one of the values is held back.
Standard library only.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import html
import ipaddress
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote, unquote_plus

MIN_LEN = 4
# Names that thousands of machines share say nothing about this one, and
# replacing them would rewrite what attackers sent ("/server-status").
GENERIC_NAMES = frozenset((
    "localhost", "localhost.localdomain", "server", "web", "www", "app", "default", "gateway", "proxy", "honeypot",
    "example.com", "www.example.com", "internal", "node", "host",
))
_ADDR_RE = re.compile(r"(?<![0-9A-Za-z.])(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,12})"
                      r"(?:\.(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,12})){1,3}(?![0-9A-Za-z])")
ARN_RE = re.compile(r"arn:aws[a-z-]*:[A-Za-z0-9:/_.*${}+=,@-]+")
AWS_ID_RE = re.compile(r"\b(?:i|vpc|subnet|sg|eni|igw|rtb|vpce|fl|vol|ami|lt|eipalloc)-[0-9a-f]{8,17}\b")
_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){4,}")
_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u00([0-9a-fA-F]{2})")

COUNTRIES: dict[str, str] = {
    "us-east-1": "US", "us-east-2": "US", "us-west-1": "US", "us-west-2": "US", "us-gov-east-1": "US",
    "us-gov-west-1": "US", "ca-central-1": "CA", "ca-west-1": "CA", "mx-central-1": "MX", "sa-east-1": "BR",
    "eu-north-1": "SE", "eu-west-1": "IE", "eu-west-2": "GB", "eu-west-3": "FR", "eu-central-1": "DE",
    "eu-central-2": "CH", "eu-south-1": "IT", "eu-south-2": "ES", "il-central-1": "IL", "me-south-1": "BH",
    "me-central-1": "AE", "af-south-1": "ZA", "ap-south-1": "IN", "ap-south-2": "IN", "ap-southeast-1": "SG",
    "ap-southeast-2": "AU", "ap-southeast-3": "ID", "ap-southeast-4": "AU", "ap-southeast-5": "MY",
    "ap-southeast-6": "NZ", "ap-southeast-7": "TH", "ap-east-1": "HK", "ap-east-2": "TW", "ap-northeast-1": "JP",
    "ap-northeast-2": "KR", "ap-northeast-3": "JP",
}


def country(region: str) -> str:
    """ZZ when the region is not known; never the region itself."""
    return COUNTRIES.get(region, "ZZ")


def _base64_forms(raw: bytes) -> set[str]:
    """The part of base64 text that raw always produces, at each alignment."""
    out = set()
    for pad in range(3):
        enc = base64.b64encode(b"\0" * pad + raw).decode("ascii").rstrip("=")
        start = (0, 2, 3)[pad]
        end = len(enc) - (0 if (pad + len(raw)) % 3 == 0 else 1)
        if end - start >= 6:
            out.add(enc[start:end])
            out.add(enc[start:end].replace("+", "-").replace("/", "_"))
    return out


def _ip_forms(value: str) -> set[str]:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return set()
    o = value.split(".")
    n = int(ip)
    return {"-".join(o), ".".join(reversed(o)), str(n), f"0x{n:08x}", f"{n:08x}", f"0{n:o}",
            ".".join(f"0x{int(x):02x}" for x in o), ".".join(f"0x{int(x):x}" for x in o),
            ".".join(f"{int(x):04o}" for x in o), f"{n >> 16:x}:{n & 0xFFFF:x}", f"{n >> 16:04x}:{n & 0xFFFF:04x}"}


def _read_address(text: str) -> set[int]:
    """What 1 to 4 decimal, octal or hexadecimal parts mean as an IPv4 address.
    A leading zero is octal to some programs and decimal to others: both."""
    out = set()
    for octal in (True, False):
        try:
            parts = [int(p, 16) if p[:2] in ("0x", "0X") else int(p, 8 if octal and p[0] == "0" and len(p) > 1 else 10)
                     for p in text.split(".")]
        except ValueError:
            continue
        n = parts[-1]
        if any(p > 255 for p in parts[:-1]) or n >= 256 ** (5 - len(parts)):
            continue
        for i, p in enumerate(parts[:-1]):
            n += p << (24 - 8 * i)
        out.add(n)
    return out


class IdentityFilter:
    def __init__(self, values: Iterable[str], sensor_id: str) -> None:
        self.sensor_id = sensor_id
        self.values = sorted({str(v).strip() for v in values if v and len(str(v).strip()) >= MIN_LEN
                              and str(v).strip().lower() not in GENERIC_NAMES},
                             key=len, reverse=True)
        self._addresses: set[int] = set()
        for v in self.values:
            with contextlib.suppress(ValueError):
                self._addresses.add(int(ipaddress.IPv4Address(v)))
        exact: set[str] = set()  # base64 depends on the case, the rest does not
        loose: set[str] = set()
        self._plain: set[str] = set()
        for v in self.values:
            names = {v} | _ip_forms(v)
            if " " in v or "-" in v:
                names |= {re.sub(r"[ _-]+", s, v) for s in ("", "-", "_", " ", ".")}
            self._plain |= {n.lower() for n in names if len(n) >= MIN_LEN}
            for n in names:
                raw = n.encode("utf-8")
                loose |= {n, quote(n, safe=""), n.replace(" ", "+"), html.escape(n), raw.hex(),
                          "".join(f"%{b:02x}" for b in raw), "".join(f"\\x{b:02x}" for b in raw),
                          ",".join(str(b) for b in raw)}
                for form in {n, n.lower(), n.upper()}:
                    exact |= _base64_forms(form.encode("utf-8"))
        pick = lambda forms: "|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True)  # noqa: E731
                                      if len(f) >= MIN_LEN) or r"(?!)"
        self._loose = re.compile(pick(loose), re.IGNORECASE)
        self._exact = re.compile(pick(exact))

    def text(self, s: str) -> str:
        s = ARN_RE.sub(self.sensor_id, s)
        s = _ADDR_RE.sub(lambda m: self.sensor_id if self._ours(m.group(0)) else m.group(0), s)
        s = AWS_ID_RE.sub(lambda m: self.sensor_id if any(m.group(0) in v for v in self.values) else m.group(0), s)
        return self._exact.sub(self.sensor_id, self._loose.sub(self.sensor_id, s))

    def _ours(self, text: str) -> bool:
        return bool(self._addresses) and not self._addresses.isdisjoint(_read_address(text))

    def apply(self, node: Any) -> Any:
        if isinstance(node, str):
            return self.text(node)
        if isinstance(node, dict):
            return {k: self.apply(v) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [self.apply(v) for v in node]
        return node

    # -- the second look ------------------------------------------------------------
    def leaks(self, s: str) -> bool:
        """Is any value still there, up to three encodings deep?"""
        layer: list[str] = [s]
        for _ in range(4):
            deeper: list[str] = []
            for t in layer:
                low = t.lower()
                if any(p in low for p in self._plain) or any(self._ours(m.group(0)) for m in _ADDR_RE.finditer(t)):
                    return True
                deeper += self._decodings(t)
            layer = deeper[:200]
        return False

    @staticmethod
    def _decodings(t: str) -> list[str]:
        out = []
        for new in (unquote_plus(t, "latin-1"), html.unescape(t),
                    _ESC_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), t)):
            if new != t:
                out.append(new)
        for m in _HEX_RE.finditer(t):
            out.append(bytes.fromhex(m.group(0)).decode("latin-1"))
        for m in _B64_RE.finditer(t):
            core = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
            for skip in range(4):  # the encoded part may start inside a longer word
                part = core[skip:]
                part = part[:len(part) // 4 * 4] if len(part) % 4 == 1 else part + "=" * (-len(part) % 4)
                try:
                    out.append(base64.b64decode(part).decode("latin-1"))
                except (ValueError, binascii.Error):
                    continue
        return out

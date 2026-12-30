"""Masking of captured credentials, before anything is written to disk.

Attackers replay leaked passwords that belong to real people, so a password,
token or session value is replaced with "masked:<length>:<hmac>". The HMAC
key is random for each install and never leaves it: the same password gives
the same mask on one install, so the operator can count it without knowing
it, and nobody can check a guess without the key.

Usernames are kept, except that an email address keeps only its domain.
When it is unclear whether a value is a secret, it is masked. A value found
to be secret in one place is also removed from every other place in the same
request. Standard library only; also used by the scripts and the reporting
function, which run it a second time with a throwaway key.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import hmac
import html
import json
import os
import re
import secrets as _secrets
import zlib
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote, quote_plus, unquote, unquote_plus

MASK_RE = re.compile(r"masked:\d{1,7}:[0-9a-f]{16}")
EMAIL_RE = re.compile(r"[^\s@*:/<>\"'=&]{1,128}@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8})")
INFLATE_MAX = 64 * 1024
GLOBAL_MIN = 6  # shorter secrets are masked in place only

_WORDS = frozenset(
    "pass password passwd passwort passphrase passcode pwd pswd psw psd psk upw pword pw passwrd secret token jwt otp pin sid sess "
    "session sessionid cred creds credential credentials apikey auth authorization bearer sig signature csrf xsrf "
    "assertion senha contrasena mdp kennwort parola motdepasse wachtwoord haslo heslo".split())
_PARTS = ("passw", "passwd", "pwd", "secret", "token", "apikey", "accesskey", "privatekey", "credential", "sessid",
          "sessionid", "passphrase", "signature")
_NOT_PASS = frozenset(("bypass", "compass", "trespass", "underpass", "overpass", "surpass", "encompass"))
_LOGIN = frozenset("user username email mail login log account uname uid userid identifier identity principal "
                   "usr usuario benutzer".split())
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_KEYCHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]$"
_SCHEMES = ("basic", "bearer", "token", "digest", "ntlm", "negotiate")

_SEP_RE = re.compile(r"=>|[=:]|%3[dDaA]")
_LEAD_RE = re.compile(r"[\s\[{(]{0,16}(\\{0,8}[\"'])?")
_BARE_RE = re.compile(r"[^\s&\"'<>]+")
_BARE_JSON_RE = re.compile(r"[^\s,}\]&\"'<>]+")
_SCHEME_RE = re.compile(r"(?i)\b(basic|bearer|digest|ntlm|negotiate)(\s{1,4}|%20|\+)([A-Za-z0-9+/=_.~%-]{8,})")
_USERINFO_RE = re.compile(r"(://[^\s/:@]{0,200}:)([^\s/]{1,512})@")
_CLI_RE = re.compile(r"(?i)((?<!\S)(?:--?(?:password|passwd|pass|token|secret)|sshpass\s{1,4}-p)\s{0,4})([^\s=][^\s]*)")
_CLI_USER_RE = re.compile(r"((?<!\S)(?:-u|--user|--proxy-user)[ =]{0,4}[^\s:=]{1,200}:)(\S+)")
_PROTO_RE = re.compile(r"(?im)^([ \t]{0,8}(?:PASS|AUTH)[ \t]{1,8})([^\r\n]+)")
_NAMEVAL_RE = re.compile(r"(?i)([\"']?)(?:name|key|field)\1\s{0,4}[:=]\s{0,4}[\"']([\w.\[\]-]{1,64})[\"']"
                         r"[\s,]{0,8}([\"']?)(?:value|val|data)\3\s{0,4}[:=]\s{0,4}[\"']([^\"']*)")
_CDATA = r"(<!\[CDATA\[.*?(?:\]\]>|\Z)|[^<]*)"
_TAG_RE = re.compile(r"(?s)(<(?:[\w-]{1,64}:)?([\w.-]{1,64})(?:\s[^<>]*)?>)" + _CDATA)
_MEMBER_RE = re.compile(r"(?s)(<name>\s{0,8}([\w.-]{1,64})\s{0,8}</name>\s{0,8}<value>\s{0,8}(?:<\w{1,16}>)?)" + _CDATA)
_RPC_RE = re.compile(r"(?s)<(/?)(params|data|methodName|name|string|value)(?:\s[^<>]*)?>" + _CDATA)
_DISPO_RE = re.compile(r"(?i)content-disposition:[^\r\n]{0,400}?[;\s]name=\"?([^\";\r\n]{1,200})\"?")
_FORM_RE = re.compile(r"[^\s=&<>{}\"]{1,256}=")
_B64_RE = re.compile(r"\s*[A-Za-z0-9+/_-]{16,}={0,2}\s*")
_OPAQUE8_RE = re.compile(r"[A-Za-z0-9+/_-]{8,400}={0,2}")
_OPAQUE_RE = re.compile(r"[A-Za-z0-9+/=_.%~:|-]{16,}")
# An attack sent in place of a secret. Kept from where it starts, or the
# rules would not see it. Narrow on purpose: passwords hold symbols too.
_PAYLOAD_RE = re.compile(
    r"(?i)\$\{(?:jndi:|\$\{|(?:lower|upper|env|sys|date|base64):|:)|\$\{ifs\}|[%$]\{[#(@]"
    r"|(?:[;|`&]|\$\()\s{0,4}(?:wget|curl|tftp|busybox|chmod|nc|bash|sh|cat|python[23]?|perl|powershell)\s{1,4}[-/\w.$]"
    r"|(?:[;|`]|\$\()\s{0,4}(?:uname|whoami|id)(?:$|[\s;|`)])"
    r"|['\")]\s{0,4}(?:or|and|union|order)\s{1,4}(?:all|select|by|sleep|['\"(\d])"
    r"|\bunion\s{1,4}(?:all\s{1,4})?select\b|(?:\.\./){2}|<\?php|<script\b|php://|\bfile:///")
_CALL_LOGIN_RE = re.compile(r"(?i)log.?in|log.?on|auth|sign.?in|session|unlock|user")
_CHPASSWD_RE = re.compile(r"([\w.-]{1,64}:)([^\s:|\"']{1,256})(?=[^\r\n|]{0,16}\|\s{0,4}(?:sudo\s{1,4})?\S{0,20}chpasswd)")
_ECHO_RE = re.compile(r"(\becho\s{1,4}(?:-\w{1,3}\s{1,4}){0,2}[\"']?)([^\"'|\r\n]{1,512}?)"
                      r"(?=[\"']?\s{0,4}\|\s{0,4}(?:sudo\s{1,4})?(?:/\S{1,16}/)?passwd\b)")
_RESP_AUTH_RE = re.compile(r"(?i)(\r?\nAUTH\r?\n(?:\$\d{1,6}\r?\n[^\r\n]{1,512}\r?\n(?=\$))?\$\d{1,6}\r?\n)([^\r\n]{1,512})")
_USERPASS_RE = re.compile(r"([\w.@+-]{1,64}):(?!//)([\x21-\x7e]{3,128})")
_EXPLOIT = ("../", "..%2f", "..%2F", "${", "$(", "`")


@functools.lru_cache(maxsize=4096)
def _words(name: str) -> Tuple[str, ...]:
    return tuple(w.rstrip("0123456789") for w in
                 re.split(r"[^a-z0-9]+", _CAMEL_RE.sub("_", name[-200:]).lower()) if w)


@functools.lru_cache(maxsize=4096)
def sensitive(name: str) -> bool:
    """Does a field with this name hold a password, token or session value?"""
    words = _words(name)
    if not words:
        return False
    if words == ("key",) or any(w in _WORDS or w.endswith("pass") and w not in _NOT_PASS for w in words):
        return True
    joined = "".join(words)
    return any(p in joined for p in _PARTS)


@functools.lru_cache(maxsize=4096)
def _login_name(name: str) -> bool:
    return any(w in _LOGIN for w in _words(name))


def mask_username(value: Optional[str]) -> Optional[str]:
    """The username, or "*@domain" when it is an email address."""
    if not value:
        return value
    return EMAIL_RE.sub(lambda m: "*@" + m.group(1), value)


def load_key(path: str) -> bytes:
    """The install's HMAC key; made on first use, readable by the service only."""
    try:
        with open(path, "rb") as fh:
            key = fh.read()
        if len(key) == 32:
            return key
    except FileNotFoundError:
        pass
    key = _secrets.token_bytes(32)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


class Masked:
    """One masked request. scrub() cleans any further text of the same request."""

    def __init__(self, path: str, query: str, headers: List[List[str]], body: bytes,
                 scrub: Callable[[str], str]) -> None:
        self.path = path
        self.query = query
        self.headers = headers
        self.body = body
        self.scrub = scrub

    @property
    def body_sha256(self) -> Optional[str]:
        return hashlib.sha256(self.body).hexdigest() if self.body else None

    def header(self, name: str) -> Optional[str]:
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None


class _Pairs(list):
    """A JSON object as its (key, value) pairs, so repeated keys are all seen."""


class Masker:
    def __init__(self, key: bytes) -> None:
        self._key = key

    def token(self, secret: str) -> str:
        try:  # bytes read as latin-1: count the characters that were typed
            secret = secret.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
        mac = hmac.new(self._key, secret.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:16]
        return f"masked:{len(secret)}:{mac}"

    def request(self, path: str = "", query: str = "", headers: Sequence[Sequence[str]] = (),
                body: bytes = b"", trust: bool = False) -> Masked:
        """trust: leave values that already look masked (stored rows only)."""
        return _Pass(self, trust).request(path or "", query or "", headers, body or b"")

    def text(self, value: str) -> str:
        p = _Pass(self, False)
        return p.everywhere(p.text(value))

    def row(self, row: Dict[str, Any], old: bool = True) -> Dict[str, Any]:
        """A stored or exported request row, masked again. old: the row may
        predate masking, so a body hash that covers a raw body is dropped."""
        out = dict(row)
        try:
            doc = json.loads(row.get("headers_json") or "[]")
            headers = [[str(k), str(v)] for k, v in (doc.items() if isinstance(doc, dict) else doc)]
        except (ValueError, TypeError):
            headers = []
        sample = row.get("body_sample")
        body = sample if isinstance(sample, bytes) else b""
        m = self.request(row.get("path") or "", row.get("query") or "", headers, body, trust=True)
        for col, new in (("path", m.path), ("query", m.query)):
            if row.get(col):
                out[col] = new
        if row.get("headers_json") is not None:
            out["headers_json"] = json.dumps(m.headers, ensure_ascii=False, separators=(",", ":"))
        for col in ("user_agent", "host", "sni"):
            if row.get(col):
                out[col] = m.header({"user_agent": "User-Agent", "host": "Host"}.get(col, "")) or m.scrub(row[col])
        if row.get("attempted_user"):
            out["attempted_user"] = mask_username(row["attempted_user"])
        if body:
            out["body_sample"] = m.body or None
        if old and row.get("body_sha256"):
            if m.body != body:
                out["body_sha256"] = m.body_sha256
            elif int(row.get("body_read") or 0) > len(body) and not MASK_RE.search(body.decode("latin-1")):
                out["body_sha256"] = None  # may cover a password past the sample
        return out


class _Pass:
    """State of one request: the secrets found so far."""

    def __init__(self, masker: Masker, trust: bool) -> None:
        self.m = masker
        self.trust = trust
        self.made: Set[str] = set()
        self.found: Dict[str, str] = {}
        self.logins: Set[str] = set()
        self.inside = False

    # -- one value ----------------------------------------------------------
    def hide(self, secret: str) -> str:
        if not secret or secret in self.made or (self.trust and MASK_RE.fullmatch(secret)):
            return secret
        attack = None if self.inside else _PAYLOAD_RE.search(secret)
        if attack:
            self.inside = True  # what follows is masked whole where it is secret
            try:
                return self.hide(secret[:attack.start()]) + self.text(secret[attack.start():])
            finally:
                self.inside = False
        tok = self.m.token(secret)
        self.made.add(tok)
        self.found[secret] = tok
        return tok

    def user(self, value: str) -> str:
        new = mask_username(value) or value
        if new != value:
            self.found[value] = new
        elif len(value) <= 200:
            self.logins.add(value)
        return new

    # -- free text ------------------------------------------------------------
    def text(self, s: str) -> str:
        if not s:
            return s
        s = _SCHEME_RE.sub(lambda m: m.group(1) + m.group(2) + self._basic(m.group(1), m.group(3)), s)
        s = _USERINFO_RE.sub(lambda m: m.group(1) + self.hide(m.group(2)) + "@", s)
        s = _NAMEVAL_RE.sub(lambda m: m.group(0)[:len(m.group(0)) - len(m.group(4))] + self.hide(m.group(4))
                            if sensitive(m.group(2)) else m.group(0), s)
        s = self._pairs(s)
        s = _CLI_RE.sub(lambda m: m.group(1) + self.hide(m.group(2)), s)
        s = _CHPASSWD_RE.sub(lambda m: m.group(1) + self.hide(m.group(2)), s)
        s = _ECHO_RE.sub(lambda m: m.group(1) + self.hide(m.group(2)), s)
        s = _RESP_AUTH_RE.sub(lambda m: m.group(1) + self.hide(m.group(2)), s)
        s = _CLI_USER_RE.sub(lambda m: m.group(1) + self.hide(m.group(2)), s)
        return _PROTO_RE.sub(lambda m: m.group(1) + self.hide(m.group(2)), s)

    def leaf(self, s: str) -> str:
        """A whole value: text, or user:password in base64."""
        new = self.text(s)
        if new != s or not 8 <= len(s) <= 400 or not _OPAQUE8_RE.fullmatch(s):
            return new
        try:
            raw = base64.b64decode(s.rstrip("=") + "=" * (-len(s.rstrip("=")) % 4), altchars=b"-_"
                                   if "-" in s or "_" in s else None, validate=True).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            return s
        m = _USERPASS_RE.fullmatch(raw)
        if not m:
            return s
        self.found[s] = "masked"
        return self.user(m.group(1)) + ":" + self.hide(m.group(2))

    def _pairs(self, s: str) -> str:
        """name=value, name: "value", 'name' => 'value' and the like."""
        out: List[str] = []
        pos = 0
        for m in _SEP_RE.finditer(s):
            i = m.start()
            if i < pos:
                continue
            head = s[max(pos, i - 96):i]
            bare = head.rstrip(" \t\r\n\\\"'")
            name = bare[len(bare.rstrip(_KEYCHARS)):]
            secret_field = bool(name) and sensitive(name)
            if not name or not (secret_field or _login_name(name)):
                continue
            lead = _LEAD_RE.match(s, m.end())
            start = lead.end() if lead else m.end()
            opener = lead.group(1) if lead else None
            if opener:
                end = s.find(opener, start)
                if len(opener) == 1:  # step over escaped quotes
                    while end > 0 and s[end - 1] == "\\":
                        end = s.find(opener, end + 1)
                end = len(s) if end < 0 else end
            else:
                v = (_BARE_JSON_RE if len(bare) != len(head) else _BARE_RE).match(s, start)
                if not v:
                    continue
                end = v.end()
            value = s[start:end]
            if not value or value.lower() in _SCHEMES or value in ("null", "true", "false"):
                continue
            new = self.hide(value) if secret_field else (self.user(value) if "@" in value else value)
            out += [s[pos:start], new]
            pos = end
        return "".join(out) + s[pos:] if out else s

    # -- forms and query strings -----------------------------------------------
    def form(self, s: str) -> str:
        parts = s.split("&")
        for i, part in enumerate(parts):
            name, eq, value = part.partition("=")
            if not eq:
                plain = unquote(part, "latin-1")
                new = self.text(plain)
                if new != plain:
                    parts[i] = quote(new, safe=":@*/", encoding="latin-1", errors="replace")
                continue
            if not value:
                continue
            key, plain = unquote_plus(name, "latin-1"), unquote_plus(value, "latin-1")
            if sensitive(key):
                new = self.hide(plain)
            elif _login_name(key):
                new = self.user(plain)
                new = self.text(plain) if new == plain else new
            else:
                new = self.leaf(plain)
            if new != plain or sensitive(key):
                done = quote(new, safe=":@*/", encoding="latin-1", errors="replace")
                self.made.add(done)  # the text pass must not mask it a second time
                parts[i] = name + "=" + done
        return "&".join(parts)

    # -- headers ------------------------------------------------------------
    def _basic(self, scheme: str, cred: str) -> str:
        if (self.trust and MASK_RE.search(cred)) or cred in self.made:
            return cred
        if scheme.lower() == "basic":
            try:
                raw = base64.b64decode(unquote(cred).strip(), validate=True).decode("utf-8")
                user, sep, pw = raw.partition(":")
                if sep:
                    self.found[cred] = "masked"
                    return self.user(user) + ":" + self.hide(pw)
            except (ValueError, UnicodeDecodeError):
                pass
        return self.hide(cred)

    def _auth(self, v: str) -> str:
        scheme, sep, cred = v.strip().partition(" ")
        if not sep or (scheme.lower() not in _SCHEMES and _PAYLOAD_RE.search(v)):
            return self.hide(v.strip())
        if self.trust and MASK_RE.search(cred):
            return v
        return scheme[:32] + " " + self._basic(scheme, cred.strip())

    def _cookie(self, v: str) -> str:
        parts = v.split(";")
        for i, part in enumerate(parts):
            name, eq, value = part.partition("=")
            val = value.strip().strip("\"")
            if not eq or not val:
                continue
            if any(x in val for x in _EXPLOIT):
                parts[i] = name + "=" + self.text(value)
            elif sensitive(name.strip()) or _OPAQUE_RE.fullmatch(val):
                parts[i] = name + "=" + self.hide(val)
            else:
                parts[i] = name + "=" + self.text(value)
        return ";".join(parts)

    def header(self, k: str, v: str) -> str:
        low = k.strip().lower()
        if low in ("authorization", "proxy-authorization"):
            return self._auth(v) if v.strip() else v
        if low in ("cookie", "cookie2"):
            return self._cookie(v)
        if sensitive(k):
            return self.hide(v)
        if "?" in v:
            base, _, q = v.partition("?")
            v = base + "?" + self.form(q)
        return self.text(v)

    # -- bodies ---------------------------------------------------------------
    def _json(self, s: str) -> Optional[str]:
        """The masked document, s itself when nothing changed, None if not JSON."""
        try:
            doc = json.loads(s, object_pairs_hook=_Pairs)
            self._dirty = False
            new = self._walk(doc, False)
            return json.dumps(new, ensure_ascii=False, separators=(",", ":")) if self._dirty else s
        except (ValueError, RecursionError):
            return None

    def _walk(self, node: Any, force: bool) -> Any:
        if isinstance(node, _Pairs):
            named = any(k.lower() in ("name", "key", "field", "param", "id") and isinstance(v, str) and sensitive(v)
                        for k, v in node)
            call = next((v for k, v in node if k.lower() == "method" and isinstance(v, str)), "")
            out: Dict[str, Any] = {}
            for k, v in node:
                if k in out:
                    self._dirty = True
                hide = force or sensitive(k) or (named and k.lower() in ("value", "val", "data", "content"))
                if (k.lower() in ("params", "args", "arguments") and isinstance(v, list) and not hide
                        and (sensitive(call) or _CALL_LOGIN_RE.search(call))):
                    # Credentials by position: (user, password, ...), or the secret alone.
                    first = 0 if sensitive(call) or len(v) == 1 else 1
                    out[k] = [self._walk(x, i >= first and isinstance(x, str)) for i, x in enumerate(v)]
                elif isinstance(v, str) and not hide and _login_name(k) and self.user(v) != v:
                    self._dirty = True
                    out[k] = self.user(v)
                else:
                    out[k] = self._walk(v, hide)
            return out
        if isinstance(node, list):
            return [self._walk(v, force) for v in node]
        if isinstance(node, str):
            new = self.hide(node) if force else self.leaf(node)
        elif force and isinstance(node, (int, float)) and not isinstance(node, bool):
            new = self.hide(str(node))
        else:
            return node
        self._dirty = self._dirty or new != node
        return new

    def _hide_cdata(self, v: str) -> str:
        if v.startswith("<![CDATA["):
            end = "]]>" if v.endswith("]]>") else ""
            return "<![CDATA[" + self.hide(v[9:len(v) - len(end)]) + end
        core = v.strip()
        return v.replace(core, self.hide(core), 1) if core else v

    def _xml(self, s: str) -> str:
        def tag(m: "re.Match[str]") -> str:
            return m.group(1) + self._hide_cdata(m.group(3)) if sensitive(m.group(2)) else m.group(0)

        s = _TAG_RE.sub(tag, s)
        s = _MEMBER_RE.sub(tag, s)
        if "<methodCall" not in s or re.search(r"<methodName>\s{0,8}(?:pingback\.|system\.list)", s):
            return s
        # XML-RPC passes credentials by position: (user, password, ...) or
        # (id, user, password, ...). Keep the first string of each list.
        out: List[str] = []
        pos, stack, last = 0, [0], ""
        for m in _RPC_RE.finditer(s):
            closing, name, value = m.groups()
            if name in ("params", "data"):
                if closing:
                    if len(stack) > 1:
                        stack.pop()
                else:
                    stack.append(0)
            elif closing or not value.strip():
                continue
            elif name == "name":
                last = value.strip()
            elif name in ("string", "value"):
                if last == "methodName":
                    last = ""
                    continue
                if stack[-1] >= 1:
                    out += [s[pos:m.start(3)], self._hide_cdata(value)]
                    pos = m.end(3)
                stack[-1] += 1
        return "".join(out) + s[pos:]

    def _multipart(self, s: str) -> str:
        out: List[str] = []
        pos = 0
        for m in _DISPO_RE.finditer(s):
            if m.start() < pos:
                continue
            gap = re.compile(r"\r?\n\r?\n").search(s, m.end(), m.end() + 2048)
            if not gap:
                continue
            end = s.find("\n--", gap.end())
            end = len(s) if end < 0 else end
            value = s[gap.end():end].rstrip("\r")
            if not value:
                continue
            new = self.hide(value) if sensitive(m.group(1)) else (
                self.user(value) if _login_name(m.group(1)) else value)
            out += [s[pos:gap.end()], new]
            pos = gap.end() + len(value)
        return "".join(out) + s[pos:]

    def body(self, raw: bytes, headers: Sequence[Sequence[str]]) -> bytes:
        if not raw:
            return raw
        head = {str(k).lower(): str(v).strip().lower() for k, v in headers}
        enc = head.get("content-encoding", "")
        if raw[:2] == b"\x1f\x8b" or enc in ("gzip", "x-gzip", "deflate"):
            for bits in (47, -15):
                try:
                    plain = zlib.decompressobj(bits).decompress(raw, INFLATE_MAX)
                except zlib.error:
                    continue
                if plain:
                    raw = plain
                    break
            else:
                return raw if self.trust else b""
        elif enc not in ("", "identity") and not self.trust:
            return b""  # it cannot be opened, so it cannot be checked
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or (b"\x00" in raw[:2] and len(raw) > 3):
            codec = "utf-16" if raw[:1] in (b"\xff", b"\xfe") else ("utf-16-be" if raw[:1] == b"\x00" else "utf-16-le")
            try:
                wide = raw[:len(raw) // 2 * 2].decode(codec).encode("utf-8")
            except (UnicodeDecodeError, UnicodeEncodeError):
                wide = b""
            if wide:
                new = self._body8(wide)
                return raw if new == wide else new
        return self._body8(raw)

    def _body8(self, raw: bytes) -> bytes:
        first = raw.lstrip()[:1]
        if first in (b"{", b"[", b"\"") or raw[:3] == b"\xef\xbb\xbf":
            try:
                text = raw.decode("utf-8-sig")
                new = self._json(text)
            except UnicodeDecodeError:
                new = None
            if new is not None:
                return raw if new is text or new == text else new.encode("utf-8", "surrogatepass")
        s = raw.decode("latin-1")
        t = s
        if first == b"<":
            t = self._xml(t)
        if "content-disposition:" in t[:65536].lower():
            t = self._multipart(t)
        elif first not in (b"{", b"[", b"<") and _FORM_RE.match(t):
            t = self.form(t)
        t = self.text(t)
        if t == s and _B64_RE.fullmatch(s):
            try:
                inner = base64.b64decode(s.strip() + "=" * (-len(s.strip()) % 4), altchars=b"-_" if "-" in s or "_" in s
                                         else None).decode("latin-1")
                new = self.form(inner) if _FORM_RE.match(inner) else self.text(inner)
                if new != inner and inner.isprintable():
                    t = base64.b64encode(new.encode("latin-1", "replace")).decode("ascii")
            except (ValueError, binascii.Error):
                pass
        return raw if t == s else t.encode("latin-1", "replace")

    # -- the whole request -------------------------------------------------------
    def _forms(self) -> List[Tuple[str, str]]:
        """Every written form of every secret found, longest first."""
        out: Dict[str, str] = {}
        for secret, tok in self.found.items():
            if len(secret) < GLOBAL_MIN or secret in self.logins or MASK_RE.fullmatch(secret):
                continue
            plain: List[str] = [secret]
            if "%" in secret:
                plain.append(unquote(secret, "latin-1"))
            for p in list(plain):
                try:
                    plain.append(p.encode("utf-8").decode("latin-1"))
                except UnicodeEncodeError:
                    pass
            for p in plain:
                raw = p.encode("utf-8", "surrogatepass")
                b64 = base64.b64encode(raw).decode("ascii").rstrip("=")
                for f in (p, quote(raw), quote(raw, safe=""), quote_plus(raw), html.escape(p), json.dumps(p)[1:-1],
                          b64):
                    if len(f) >= GLOBAL_MIN:
                        out.setdefault(f, tok)
        return sorted(out.items(), key=lambda kv: -len(kv[0]))

    def everywhere(self, s: str, forms: Optional[Iterable[Tuple[str, str]]] = None) -> str:
        for f, tok in (self._forms() if forms is None else forms):
            if f in s:
                s = s.replace(f, tok)
        return s

    def request(self, path: str, query: str, headers: Sequence[Sequence[str]], body: bytes) -> Masked:
        hs = [[str(k), self.header(str(k), str(v))] for k, v in headers]
        new_body = self.body(body, headers)
        q = self.text(self.form(query)) if query else query
        p = self.text(path)
        if "%" in p:
            plain = unquote(p, "latin-1")
            new = self.text(plain)
            if new != plain:
                p = quote(new, safe=":@*/;=,!$'()+", encoding="latin-1", errors="replace")
        forms = self._forms()
        if forms:
            p, q = self.everywhere(p, forms), self.everywhere(q, forms)
            hs = [[self.everywhere(k, forms), self.everywhere(v, forms)] for k, v in hs]
            s = new_body.decode("latin-1")
            t = self.everywhere(s, forms)
            new_body = new_body if t == s else t.encode("latin-1", "replace")
        return Masked(p, q, hs, new_body, lambda v: self.everywhere(self.text(v), forms))

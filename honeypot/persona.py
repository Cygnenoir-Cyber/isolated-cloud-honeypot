"""The made-up company one install pretends to be.

Everything a visitor can see is generated from a random seed made on the
instance at install time: names, page text, markup, colours, API version,
users, banners, header order and planted secrets. Two installs therefore
share no page, and no string longer than common web boilerplate, that a
scanner could use to recognise the project. The same seed always gives the
same persona. Standard library only.

    python3 -m honeypot.persona --cert-name SEED   # for deploy/install.sh
"""

from __future__ import annotations

import base64
import hashlib
import random
import re
import sys
from collections.abc import Iterable, Sequence
from typing import Any
from urllib.parse import quote, unquote

SEED_RE = re.compile(r"^[A-Za-z0-9]{8,64}$")
OLD_SITE_NAME = "Acme Data Exchange"  # every install before 1.2 had this one

_ON = "b br c ch d dr f fr g gr h j k kl l m n p pr r s sk sl st t tr v w z".split()
_V = "a e i o u a e i o ia eo".split()
_END = "n r l s x m nd rn lt st k th".split() + [""] * 4
_SUFFIX = "Labs Systems Cloud Data Works Hub Networks Logic Stack Grid Desk Point Flow Base Digital".split()
_FIRST = ("Maya Jonas Priya Tomas Elena Farid Nora Luca Aisha Pavel Ines Marcus Yuki Dana Omar Greta Ravi Sofia "
          "Henrik Lucia Kofi Mina Oscar Tara Emil Zoe Hugo Leila Anton Rosa").split()

# (things, record, metric, areas)
_THEMES: list[tuple[str, str, str, Sequence[str]]] = [
    ("shipments", "container", "transit days", ("Tracking", "Carriers", "Customs", "Warehouses", "Routing", "Claims")),
    ("invoices", "ledger entry", "days to pay", ("Billing", "Tax", "Approvals", "Vendors", "Payouts", "Statements")),
    ("bookings", "reservation", "occupancy", ("Calendars", "Guests", "Rates", "Channels", "Housekeeping", "Reviews")),
    ("lab samples", "assay", "turnaround", ("Intake", "Plates", "Results", "Protocols", "Freezers", "Couriers")),
    ("work orders", "job sheet", "first-fix rate", ("Dispatch", "Crews", "Parts", "Assets", "Safety", "Surveys")),
    (
        "meter readings",
        "interval read",
        "load factor",
        ("Meters", "Tariffs", "Outages", "Forecasts", "Sites", "Export"),
    ),
    (
        "candidates",
        "application",
        "time to hire",
        ("Sourcing", "Interviews", "Offers", "Referrals", "Pipelines", "Forms"),
    ),
    ("harvest lots", "field log", "yield", ("Fields", "Sensors", "Irrigation", "Storage", "Grading", "Traceability")),
    ("support tickets", "conversation", "reply time", ("Inbox", "Macros", "Queues", "Surveys", "Escalations", "Voice")),
    ("policies", "claim file", "loss ratio", ("Quotes", "Underwriting", "Claims", "Renewals", "Brokers", "Documents")),
    (
        "course credits",
        "transcript",
        "completion rate",
        ("Enrolment", "Timetables", "Grades", "Faculty", "Exams", "Library"),
    ),
    ("spare parts", "stock line", "fill rate", ("Catalogue", "Suppliers", "Reorders", "Returns", "Pricing", "Bins")),
]

# Shapes of real provider keys. A planted secret never matches one of these.
PROVIDER_RE = re.compile(r"^(AKIA|ASIA|AIza|sk|pk|rk|gh[pousr]|github|glpat|xox|eyJ|SG|hf|npm|pypi|dop|shp|key|ya29|"
                         r"EAA|AC|SK|whsec|sq0|AGE)|^[0-9a-f]+$", re.IGNORECASE)
SECRET_LABELS = ("APPKEY", "DBPASS", "APITOKEN", "JWT", "GIT", "CONFIG", "USERS")
SECRET_SOURCES = {"APPKEY": "/.env", "DBPASS": "/.env", "APITOKEN": "/.env", "JWT": "/.env",
                  "GIT": "/.git/config", "CONFIG": "/config.json", "USERS": "/api/v1/users"}
# 32, 40 and 64 characters are left out: too many real keys have those lengths.
_SECRET_LENGTHS = (27, 29, 30, 31, 33, 34, 35, 37, 38, 41, 42)
_ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

_CERT_NAMES = ("localhost", "localhost.localdomain", "server", "web", "www", "app", "default", "gateway", "proxy",
               "example.com", "www.example.com", "internal", "node", "host")
_SERVERS = ("nginx", "nginx/1.18.0 (Ubuntu)", "nginx/1.22.1", "nginx/1.24.0", "nginx/1.24.0 (Ubuntu)", "nginx/1.25.3",
            "nginx/1.26.2", "Apache", "Apache/2.4.52 (Ubuntu)", "Apache/2.4.57 (Debian)", "Apache/2.4.58 (Ubuntu)",
            "Apache/2.4.62 (Debian)", "openresty", "openresty/1.21.4.1", "Caddy", "envoy", "gunicorn", "Kestrel")

_SPIN_RE = re.compile(r"\{([^{}]*)\}")


class Persona:
    def __init__(self, seed: str, site_name: str = "", server_header: str = "") -> None:
        if not SEED_RE.match(seed or ""):
            raise ValueError("persona seed must be 8 to 64 letters and digits")
        self.seed = seed
        self.brand = self.name("brand")
        self.site = site_name or (self.brand + self.pick("suffix", ["", " " + self.pick("sfx", _SUFFIX)]))
        self.slug = re.sub(r"[^a-z0-9]+", "", self.site.lower()) or self.brand.lower()
        self.things, self.record, self.metric, areas = self.pick("theme", _THEMES)
        self.areas: list[str] = self.shuffle("areas", areas)
        self.year = self.r("year").randint(2021, 2026)
        r = self.r("version")
        self.version = f"{r.randint(1, 9)}.{r.randint(0, 24)}.{r.randint(0, 19)}"
        self.api = self.pick("api", ["v1", "v2", "v3", "v4"])
        self.server_header = server_header or self.pick("server", _SERVERS)
        self.cert_name = self.pick("cert", _CERT_NAMES)
        self.realm = self.pick("realm", ["Admin", "Administration", "Staff only", "Restricted area", "Private",
                                         "Login required", "Internal", self.site, self.brand + " admin"])
        r = self.r("hint")
        self.password_hint = (r.randint(6, 10), r.choice((12, 14, 15, 16, 18, 20, 24)))
        self.css_path = "/{}/{}.css".format(
            self.pick("cssdir", ["static", "assets", "css", "dist", "public", "build", "_app", "media"]),
            self.word("cssfile") + self.pick("csshash", ["", "." + "{:08x}".format(self.r("ch").getrandbits(32))]))
        # Cookie names of the sign-in page. __Host- keeps them HTTPS-only.
        self.pre_cookie = "__Host-" + self.word("ck1")
        self.session_cookie = "__Host-" + self.word("ck2") + "s"
        self.secrets: dict[str, str] = {lab: self._secret(lab) for lab in SECRET_LABELS}
        self._by_value = {v: k for k, v in self.secrets.items()}
        self._classes: dict[str, str] = {}
        self.pages: dict[str, bytes] = {}  # rendered documents, by name

    # -- deterministic randomness ---------------------------------------------
    def r(self, key: str) -> random.Random:
        return random.Random(hashlib.sha256((self.seed + "|" + key).encode()).digest())  # nosec B311 - seeded decoy text, not a key

    def pick(self, key: str, options: Sequence[Any]) -> Any:
        return self.r(key).choice(list(options))

    def shuffle(self, key: str, items: Iterable[Any]) -> list[Any]:
        out = list(items)
        self.r(key).shuffle(out)
        return out

    def word(self, key: str, syllables: int = 2) -> str:
        r = self.r("w:" + key)
        return "".join(r.choice(_ON) + r.choice(_V) for _ in range(syllables)) + r.choice(_END)

    def name(self, key: str) -> str:
        return self.word("n:" + key, 2).capitalize()

    def say(self, key: str, text: str) -> str:
        """Resolve {a|b|c} choices, innermost first."""
        r = self.r("s:" + key)
        while True:
            text, n = _SPIN_RE.subn(lambda m: r.choice(m.group(1).split("|")), text)
            if not n:
                return text

    def cls(self, role: str) -> str:
        """This install's CSS class name for a role."""
        if role not in self._classes:
            self._classes[role] = self.word("c:" + role) + self.pick(
                "cs:" + role, ["", "-" + self.word("d:" + role, 1)]
            )
        return self._classes[role]

    # -- planted secrets --------------------------------------------------------
    def _secret(self, label: str) -> str:
        r = self.r("secret:" + label)
        while True:
            v = "".join(r.choice(_ALNUM) for _ in range(r.choice(_SECRET_LENGTHS)))
            if not PROVIDER_RE.search(v) and re.search(r"\d", v) and re.search(r"[a-z]", v) and re.search(r"[A-Z]", v):
                return v

    def without_secrets(self, text: str) -> str:
        """text with each planted value replaced by "planted:<label>"."""
        for label, value in self.secrets.items():
            for form in (value, quote(value, safe="")):
                text = text.replace(form, "planted:" + label)
        return text

    def find_secret(self, texts: Iterable[str]) -> str | None:
        """The label of the first planted secret in any of these texts, as sent,
        percent-encoded or inside base64."""
        for t in texts:
            if not t:
                continue
            seen = [t]
            if "%" in t:
                seen.append(unquote(t))
            for m in re.finditer(r"[A-Za-z0-9+/_-]{24,4096}={0,2}", t):
                try:
                    raw = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
                    seen.append(base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("latin-1"))
                except ValueError:
                    pass
            for s in seen:
                for value, label in self._by_value.items():
                    if value in s:
                        return label
        return None

    # -- people and hosts -----------------------------------------------------
    def users(self) -> list[dict[str, Any]]:
        r = self.r("users")
        roles = self.pick("roles", [("admin", "viewer", "editor"), ("owner", "member", "guest"),
                                    ("superuser", "analyst", "operator"), ("root", "staff", "readonly")])
        style = r.randint(0, 2)
        out = []
        for i, first in enumerate(r.sample(_FIRST, r.randint(3, 7))):
            last = self.name(f"last{i}")
            local = (f"{first}.{last}", f"{first[0]}{last}", first)[style].lower()
            out.append({"id": r.randint(2, 9000), "name": f"{first} {last}", "email": f"{local}@{self.slug}.example",
                        "role": roles[0] if i == 0 else r.choice(roles[1:])})
        return out

    def host(self, role: str) -> str:
        return self.pick("h:" + role, [f"{role}-{self.word('hn' + role, 1)}", f"{self.word('hn' + role)}-{role}",
                                       f"{role}{self.r('hx' + role).randint(1, 40)}"]) + f".{self.slug}.internal"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != "--cert-name":
        print("usage: python3 -m honeypot.persona --cert-name SEED", file=sys.stderr)
        return 2
    print(Persona(args[1]).cert_name)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Operator console pages, rendered on the server.

Layout: the "Night ops" structure (left rail with logo, navigation and the
instance card; top bar with title, time range, search and live indicator;
content; footer) in the "Daylight" palette from console.css.

Every value that comes from a capture (paths, user agents, usernames, place
names, anything an attacker can influence) goes through html.escape. Pages
carry no inline style or event attributes and no inline script: the only
script is /console/assets/console.js, which the CSP allows. Bars, gauges and
sparklines are small SVGs drawn with attributes, not styles.
"""

from __future__ import annotations

import datetime as dt
import html
import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote, urlencode

from .. import rules as rules_mod
from ..persona import SECRET_SOURCES

DOCS_URL = "https://cygnenoir-cyber.github.io/isolated-cloud-honeypot/"
COMPANY_URL = "https://cygnenoircyber.com"
DBIP_URL = "https://db-ip.com"

NAV: list[tuple[str, str]] = [
    ("/console", "Overview"), ("/console/feed", "Live feed"), ("/console/map", "World map"),
    ("/console/ips", "IP intelligence"), ("/console/canaries", "Canaries"),
    ("/console/logins", "Login attempts"),
]
NAV_ADMIN: list[tuple[str, str]] = [
    ("/console/integrations", "Integrations"), ("/console/settings", "Settings"),
]
RANGE_KEYS = ("1h", "24h", "7d", "30d")
CLASS_LABELS: dict[str, str] = {
    "scanner": "Scanner",
    "script": "Script",
    "automation": "Browser automation",
    "ai_crawler": "AI crawler",
    "ai_agent": "AI agent",
    "crawler": "Crawler",
    "browser": "Browser",
    "unknown": "Unknown",
    "none": "No user agent",
}
MIX_LABELS: dict[str, str] = {
    "scanner": "Scanners",
    "script": "Scripts",
    "automation": "Browser automation",
    "ai_crawler": "AI crawlers",
    "ai_agent": "AI agents",
    "crawler": "Crawlers",
    "browser": "Browsers",
    "unknown": "Unknown",
    "none": "No user agent",
}
BAND_LABELS = {"high": "75 to 100", "medium": "25 to 74", "low": "under 25", "unknown": "not checked"}
CC_RE = re.compile(r"^[A-Z]{2}$")
METHOD_CLASS = {"GET": "m-get", "HEAD": "m-get", "POST": "m-post", "PUT": "m-post",
                "PATCH": "m-post", "DELETE": "m-del"}
PILLS = {"forged": "<span class=\"pill bad\">canary</span>",
         "ok": "<span class=\"pill ok\">signed in</span>"}
FEED_LIMIT = 200
OVERVIEW_ROWS = 25


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def e(value: Any) -> str:
    """Escaped text; None is empty."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("latin-1")
    return html.escape(str(value), quote=True)


def band(score: Any) -> str:
    """Score band: high 75 to 100, medium 25 to 74, low 0 to 24, unknown."""
    if isinstance(score, bool) or score is None:
        return "unknown"
    try:
        s = int(score)
    except (TypeError, ValueError):
        return "unknown"
    if s >= 75:
        return "high"
    if s >= 25:
        return "medium"
    return "low"


def num(n: Any) -> str:
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return "0"


def to_int(n: Any) -> int:
    try:
        return int(n)
    except (TypeError, ValueError):
        return 0


def fmt_time(ts: Any, date: bool = False) -> str:
    try:
        t = dt.datetime.fromtimestamp(float(ts), dt.timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return ""
    return t.strftime("%Y-%m-%d %H:%M:%S" if date else "%H:%M:%S")


def fmt_when(ts: Any, now: float) -> str:
    """Time of day for today, date and time otherwise (UTC)."""
    try:
        same_day = int(float(ts) // 86400) == int(now // 86400)
    except (TypeError, ValueError):
        return ""
    return fmt_time(ts, date=not same_day)


def pick(d: Any, *names: str) -> Any:
    """First non-empty value among names, looking in d and its geo/intel parts."""
    if not isinstance(d, dict):
        return None
    scopes = [d] + [d[k] for k in ("geo", "intel", "location", "abuseipdb") if isinstance(d.get(k), dict)]
    for name in names:
        for scope in scopes:
            v = scope.get(name)
            if v is not None and v != "":
                return v
    return None


def pairs(seq: Any) -> list[tuple[Any, int]]:
    """Normalise [(value, count)], [[value, count]] or [{...}] to (value, count) tuples."""
    out: list[tuple[Any, int]] = []
    if isinstance(seq, dict):
        seq = list(seq.items())
    for item in seq or []:
        if isinstance(item, dict):
            count = pick(item, "count", "n", "requests")
            value = None
            for k, v in item.items():
                if k not in ("count", "n", "requests"):
                    value = v
                    break
            out.append((value, to_int(count)))
        elif isinstance(item, (list, tuple)) and item:
            out.append((item[0], to_int(item[-1]) if len(item) > 1 else 0))
        else:
            out.append((item, 0))
    return out


def ip_href(ip: Any) -> str:
    return "/console/ip/" + quote(str(ip), safe=":.")


def cc_html(code: Any) -> str:
    code = (code or "")
    if isinstance(code, str) and CC_RE.match(code):
        return f"<span class=\"cc\">{code}</span>"
    return "<span class=\"cc cc-none\">??</span>"


def score_html(score: Any) -> str:
    b = band(score)
    text = e(to_int(score)) if b != "unknown" else "n/a"
    return f"<span class=\"score b-{b}\">{text}</span>"


def method_html(method: Any) -> str:
    m = str(method or "")[:16]
    return f"<span class=\"m {METHOD_CLASS.get(m, 'm-other')}\">{e(m) or '?'}</span>"


def class_html(ua_class: Any) -> str:
    c = ua_class if ua_class in CLASS_LABELS else "unknown"
    return f"<span class=\"cl cl-{c}\">{CLASS_LABELS[c]}</span>"


def status_html(status: Any) -> str:
    s = to_int(status)
    cls = "ok" if 200 <= s < 300 else ("warn" if s >= 500 else "dim")
    return f"<td class=\"mono {cls}\">{s or ''}</td>"


def clip(text: Any, n: int) -> str:
    s = "" if text is None else (bytes(text).decode("latin-1") if isinstance(text, (bytes, bytearray))
                                 else str(text))
    return s if len(s) <= n else s[:n - 3] + "..."


def request_text(r: dict[str, Any]) -> str:
    path = pick(r, "path") or ""
    query = pick(r, "query")
    return str(path) + ("?" + str(query) if query else "")


def network_text(d: dict[str, Any]) -> str:
    asn = pick(d, "asn")
    org = pick(d, "as_org", "isp", "org")
    if asn and org:
        return f"AS{to_int(asn)} {org}"
    if asn:
        return f"AS{to_int(asn)}"
    return str(org or "")


def place_text(d: dict[str, Any]) -> str:
    city = pick(d, "city")
    country = pick(d, "country_name", "country")
    return ", ".join(str(x) for x in (city, country) if x)


# ---------------------------------------------------------------------------
# SVG pieces (attributes only, so the strict CSP holds)
# ---------------------------------------------------------------------------

def spark_points(values: Sequence[Any], w: float = 132.0, h: float = 32.0) -> str:
    vals = [to_int(v) for v in values] or [0]
    if len(vals) == 1:
        vals = vals * 2
    top = max(vals) or 1
    step = w / (len(vals) - 1)
    return " ".join(f"{round(i * step, 1)},{round(h - 3 - (v / top) * (h - 6), 1)}"
                    for i, v in enumerate(vals))


def sparkline(values: Sequence[Any], tone: str, series: str) -> str:
    return (f"<svg class=\"spark\" viewBox=\"0 0 132 32\" preserveAspectRatio=\"none\" "
            f"aria-hidden=\"true\"><polyline class=\"s-{tone}\" data-series=\"{e(series)}\" "
            f"points=\"{spark_points(values)}\"/></svg>")


def hbar(value: int, top: int) -> str:
    width = round(100.0 * value / top, 1) if top else 0.0
    return ("<svg class=\"bar\" viewBox=\"0 0 100 6\" preserveAspectRatio=\"none\" aria-hidden=\"true\">"
            "<rect class=\"bar-track\" width=\"100\" height=\"6\" rx=\"3\"/>"
            f"<rect class=\"bar-fill\" width=\"{width}\" height=\"6\" rx=\"3\"/></svg>")


def mixbar(parts: list[tuple[str, int]]) -> str:
    total = sum(n for _, n in parts) or 1
    x = 0.0
    rects = []
    for cls, n in parts:
        w = 100.0 * n / total
        if w <= 0:
            continue
        rects.append(f"<rect class=\"mx-{cls}\" x=\"{round(x, 2)}\" width=\"{round(max(w - 0.4, 0.2), 2)}\" "
                     "height=\"10\"/>")
        x += w
    return ("<svg class=\"mix\" viewBox=\"0 0 100 10\" preserveAspectRatio=\"none\" aria-hidden=\"true\">"
            + "".join(rects) + "</svg>")


def gauge(score: Any) -> str:
    b = band(score)
    filled = max(0, min(100, to_int(score))) if b != "unknown" else 0
    return ("<svg class=\"gauge-svg\" viewBox=\"0 0 120 70\" aria-hidden=\"true\">"
            "<path class=\"g-track\" d=\"M10 60 A50 50 0 0 1 110 60\" pathLength=\"100\"/>"
            f"<path class=\"g-fill b-{b}\" d=\"M10 60 A50 50 0 0 1 110 60\" pathLength=\"100\" "
            f"stroke-dasharray=\"{filled} 100\"/></svg>")


# ---------------------------------------------------------------------------
# Page context and layout
# ---------------------------------------------------------------------------

class PageCtx:
    """What every page needs: the app, the console CSRF token, validated params."""

    def __init__(self, app: Any, csrf: str, params: Any, now: float) -> None:
        self.app = app
        self.csrf = csrf
        self.params = params
        self.now = now
        self.range_key = getattr(params, "range_key", "24h")
        self.since = now - getattr(params, "range_s", 86400.0)

    @property
    def store(self) -> Any:
        return self.app.store

    @property
    def cfg(self) -> Any:
        return self.app.cfg


def _version() -> str:
    from .. import __version__
    return __version__


def _rail(ctx: PageCtx, active: str) -> str:
    on = " class=\"on\" aria-current=\"page\""

    def links(items: list[tuple[str, str]]) -> str:
        return "".join(f"<a href=\"{href}\"{on if href == active else ''}>{label}</a>"
                       for href, label in items)
    cfg = ctx.cfg
    return (
        "<aside class=\"rail\">"
        "<a class=\"brand\" href=\"/console\"><img src=\"/console/assets/honeypot.svg\" alt=\"\" "
        "width=\"34\" height=\"34\"><span><b>Honeypot</b><small>isolated cloud</small></span></a>"
        f"<nav aria-label=\"Console\">{links(NAV)}<div class=\"sep\"></div>{links(NAV_ADMIN)}</nav>"
        "<div class=\"inst\"><div class=\"dim small caps\">Instance</div>"
        f"<div class=\"mono\">{e(cfg.instance_id)}</div>"
        f"<div class=\"dim small\">{e(cfg.region)}, release {e(_version())}</div>"
        "<div class=\"sealed\"><span class=\"dot\"></span>Egress sealed, S3 only</div>"
        "<form class=\"logout\" method=\"post\" action=\"/logout\">"
        f"<input type=\"hidden\" name=\"csrf\" value=\"{e(ctx.csrf)}\">"
        "<button type=\"submit\" class=\"btn\">Sign out</button></form></div>"
        "</aside>")


def _range_switch(ctx: PageCtx) -> str:
    on = " class=\"on\" aria-current=\"true\""
    items = "".join(f"<a href=\"?range={k}\"{on if k == ctx.range_key else ''}>{k}</a>"
                    for k in RANGE_KEYS)
    return f"<nav class=\"seg\" aria-label=\"Time range\">{items}</nav>"


def _topbar(ctx: PageCtx, title: str, ranged: bool, live: bool) -> str:
    seg = _range_switch(ctx) if ranged else ""
    if live:
        status = ("<div class=\"live\" id=\"live\" data-live=\"1\"><span class=\"dot\"></span>"
                  f"<span id=\"live-label\">Live, updated at {fmt_time(ctx.now)} UTC</span></div>")
    else:
        status = ("<div class=\"live idle\"><span class=\"dot\"></span>"
                  f"<span>Rendered at {fmt_time(ctx.now)} UTC</span></div>")
    q = getattr(ctx.params, "q", "")
    return (
        f"<header class=\"top\"><h1>{e(title)}</h1>{seg}"
        "<form class=\"search\" method=\"get\" action=\"/console/ips\" role=\"search\">"
        "<input type=\"search\" name=\"q\" maxlength=\"45\" placeholder=\"Search IP address\" "
        f"aria-label=\"Search IP address\" value=\"{e(q)}\"></form>{status}</header>")


def _footer() -> str:
    return (
        "<footer class=\"foot\"><div class=\"foot-l\">"
        "<img src=\"/console/assets/honeypot.svg\" alt=\"\" width=\"18\" height=\"18\">"
        f"<b>Isolated Cloud Honeypot {e(_version())}</b>"
        f"<a href=\"{DOCS_URL}\" rel=\"noopener noreferrer\">Docs</a>"
        f"<a href=\"{DBIP_URL}\" rel=\"noopener noreferrer\">IP geolocation by DB-IP</a></div>"
        f"<a class=\"madeby\" href=\"{COMPANY_URL}\" rel=\"noopener noreferrer\">"
        "<span class=\"dim\">Made by</span>"
        "<img src=\"/console/assets/cygne.png\" alt=\"\" width=\"30\" height=\"30\">"
        "<b>Cygne Noir Cyber</b><span class=\"dim\">cygnenoircyber.com</span></a></footer>")


def layout(ctx: PageCtx, active: str, title: str, content: str, ranged: bool = False,
           live: bool = False) -> bytes:
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<meta name=\"referrer\" content=\"no-referrer\">"
        f"<title>{e(title)} | Operator console</title>"
        "<link rel=\"icon\" href=\"/console/assets/honeypot.svg\" type=\"image/svg+xml\">"
        "<link rel=\"stylesheet\" href=\"/console/assets/console.css\">"
        "<script src=\"/console/assets/console.js\" defer></script>"
        "</head><body><div class=\"shell\">"
        f"{_rail(ctx, active)}<main class=\"main\">{_topbar(ctx, title, ranged, live)}"
        f"{content}{_footer()}</main></div></body></html>"
    ).encode()


def panel(title: str, body: str, extra: str = "", cls: str = "") -> str:
    return (f"<section class=\"panel {cls}\"><div class=\"ph\"><h2>{e(title)}</h2>{extra}</div>"
            f"{body}</section>")


def empty(text: str) -> str:
    return f"<p class=\"empty\">{e(text)}</p>"


# ---------------------------------------------------------------------------
# Shared blocks
# ---------------------------------------------------------------------------

FEED_HEAD = ("<thead><tr><th>Time</th><th>Source</th><th>Request</th><th>Client</th>"
             "<th>AbuseIPDB</th><th>Status</th></tr></thead>")


def feed_row(r: dict[str, Any], now: float) -> str:
    ip = pick(r, "ip", "src_ip") or ""
    req = request_text(r)
    org = network_text(r)
    return (
        f"<tr data-ip=\"{e(ip)}\" data-id=\"{to_int(pick(r, 'id'))}\">"
        f"<td class=\"mono dim\">{e(fmt_when(pick(r, 'ts'), now))}</td>"
        f"<td>{cc_html(pick(r, 'country_code', 'cc'))} "
        f"<a class=\"mono ip\" href=\"{e(ip_href(ip))}\">{e(ip)}</a>"
        f"<div class=\"dim small org\">{e(clip(org, 48))}</div></td>"
        f"<td class=\"req\">{method_html(pick(r, 'method'))} "
        f"<span class=\"mono path\">{e(clip(req, 160))}</span></td>"
        f"<td>{class_html(pick(r, 'ua_class'))}</td>"
        f"<td>{score_html(pick(r, 'score', 'abuse_score', 'abuseipdb_score'))}</td>"
        f"{status_html(pick(r, 'status'))}</tr>")


def feed_table(rows: list[dict[str, Any]], now: float, query: str, limit: int,
               live: bool = True) -> str:
    after = max([to_int(pick(r, "id")) for r in rows] or [0])
    body = "".join(feed_row(r, now) for r in rows)
    attrs = (f" id=\"live-table\" data-after=\"{after}\" data-query=\"{e(query)}\" "
             f"data-max=\"{limit}\"") if live else ""
    note = "" if rows else empty("No requests yet. New ones appear here as they arrive.")
    return (f"<div class=\"table-wrap\"><table class=\"feed\"{attrs}>{FEED_HEAD}"
            f"<tbody>{body}</tbody></table></div>{note}")


def ip_panel(profile: dict[str, Any] | None, ip: str, now: float) -> str:
    """The side panel; console.js rebuilds the same structure on row click."""
    if not ip:
        return ("<aside class=\"panel drawer\" id=\"ip-panel\"><div class=\"ph\"><h2>IP profile</h2></div>"
                + empty("Select a request to see who sent it.") + "</aside>")
    p = profile or {}
    score = pick(p, "score", "abuse_score")
    b = band(score)
    reports = pick(p, "total_reports")
    users = pick(p, "distinct_users")
    rows = [
        ("Reports", f"{num(reports)} from {num(users)} users" if reports is not None else "not checked"),
        ("Last reported", pick(p, "last_reported") or ""),
        ("Network", network_text(p)),
        ("Usage", pick(p, "usage_type") or ""),
        ("Location", (place_text(p) + " (approx.)") if place_text(p) else "unknown"),
        ("Seen here", _seen_text(p, now)),
        ("JA4", _first_value(pick(p, "ja4", "ja4s"))),
    ]
    dl = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in rows if v)
    return (
        "<aside class=\"panel drawer\" id=\"ip-panel\">"
        f"<div class=\"ph\"><h2 class=\"mono\">{e(ip)}</h2>{cc_html(pick(p, 'country_code', 'cc'))}</div>"
        f"<div class=\"gauge\">{gauge(score)}<div><div class=\"val b-{b}\">"
        f"{e(to_int(score)) if b != 'unknown' else 'n/a'}</div>"
        "<div class=\"dim small\">AbuseIPDB confidence</div></div></div>"
        f"<dl>{dl}</dl><div class=\"btns\"><a class=\"btn primary\" href=\"{e(ip_href(ip))}\">"
        "Full profile</a></div></aside>")


def _first_value(v: Any) -> str:
    if isinstance(v, (list, tuple)):
        items = pairs(v)
        return str(items[0][0]) if items and items[0][0] else ""
    return "" if v is None else str(v)


def _seen_text(p: dict[str, Any], now: float) -> str:
    count = pick(p, "request_count", "count", "total")
    if count is None and isinstance(p.get("requests"), int):
        count = p.get("requests")
    first = pick(p, "first_seen", "first")
    last = pick(p, "last_seen", "last")
    parts = []
    if count is not None:
        parts.append(f"{num(count)} requests")
    if first:
        parts.append("first " + fmt_when(first, now))
    if last:
        parts.append("last " + fmt_when(last, now))
    return ", ".join(parts)


def _q(store: Any, sql: str, args: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    return [dict(r) for r in store.query(sql, args)]


# The source address as ip_geo and ip_intel key it (IPv4-mapped IPv6 as IPv4),
# the same constant expression queries.py uses. No input is ever formatted in.
SRC = "(CASE WHEN r.src_ip LIKE '::ffff:%.%' THEN substr(r.src_ip, 8) ELSE r.src_ip END)"
JOINS = f"LEFT JOIN ip_geo g ON g.ip = {SRC} LEFT JOIN ip_intel i ON i.ip = {SRC}"
LOGIN_SQL = ("((r.route IN ('/login', '/api/v1/auth/login', '/admin') AND r.method = 'POST')"
             " OR (r.attempted_user IS NOT NULL AND r.attempted_user != ''))")


def map_block(ctx: PageCtx, points: list[dict[str, Any]]) -> str:
    from . import worldmap
    svg = worldmap.render(points, ctx.cfg.region)
    legend = ("<div class=\"legend\">"
              + "".join(f"<span><i class=\"lg b-{b}\"></i>{BAND_LABELS[b]}</span>"
                        for b in ("high", "medium", "low", "unknown"))
              + "<span class=\"dim\">AbuseIPDB score, dot size is volume</span></div>")
    from . import queries
    unknown = queries.location_unknown(ctx.store, ctx.since)
    foot = (f"<p class=\"dim small map-note\">Location unknown: {num(unknown)} requests"
            f" (private, reserved or not in the database).</p>")
    if not points:
        foot = empty("No locations to draw yet. Points appear once requests from public "
                     "addresses are located.") + foot
    return panel("Where requests come from", f"<div class=\"map-wrap\">{svg}</div>{foot}", legend,
                 "map-panel")


def top_countries_block(summary: dict[str, Any], range_key: str, limit: int = 8) -> str:
    items = []
    for item in (summary.get("top_countries") or [])[:limit]:
        if isinstance(item, dict):
            items.append((item.get("code"), item.get("name"), to_int(item.get("count"))))
        elif isinstance(item, (list, tuple)) and len(item) >= 3:
            items.append((item[0], item[1], to_int(item[2])))
    if not items:
        return empty("No located requests in this range.")
    top = max(n for _, _, n in items) or 1
    lis = []
    for code, name, n in items:
        label = e(name or code or "Unknown")
        if isinstance(code, str) and CC_RE.match(code):
            label = f"<a href=\"/console/feed?country={code}\">{label}</a>"
        lis.append(f"<li>{cc_html(code)}<span class=\"cn\">{label}</span>{hbar(n, top)}"
                   f"<span class=\"mono num\">{num(n)}</span></li>")
    return f"<ul class=\"top\">{''.join(lis)}</ul>"


def client_mix_block(summary: dict[str, Any]) -> str:
    mix = [(c if c in MIX_LABELS else "unknown", n) for c, n in pairs(summary.get("client_mix"))]
    merged: dict[str, int] = {}
    for c, n in mix:
        merged[c] = merged.get(c, 0) + n
    parts = sorted(merged.items(), key=lambda x: -x[1])
    total = sum(n for _, n in parts)
    if not total:
        return empty("No requests in this range.")
    legend = "".join(
        f"<span><i class=\"lg mx-{c}\"></i>{MIX_LABELS[c]} {round(100.0 * n / total)}%</span>"
        for c, n in parts if n)
    return f"{mixbar(parts)}<div class=\"mixl small\">{legend}</div>"


def _summary(ctx: PageCtx) -> dict[str, Any]:
    from . import queries
    return queries.summary(ctx.store, ctx.since, ctx.now) or {}


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

STAT_CARDS = [
    ("requests", "Requests", "primary"), ("unique_ips", "Unique IPs", "violet"),
    ("countries", "Countries", "violet"), ("flagged", "AbuseIPDB flagged", "high"),
    ("canary_replays", "Canary replays", "medium"), ("login_attempts", "Login attempts", "primary"),
]


def _change(cur: int, prev: int, range_key: str) -> str:
    if not prev:
        return f"<div class=\"sub dim\">in the last {e(range_key)}</div>"
    pct = round(100.0 * (cur - prev) / prev)
    cls = "up" if pct > 0 else ("down" if pct < 0 else "dim")
    sign = "+" if pct > 0 else ""
    return f"<div class=\"sub {cls}\">{sign}{pct}% vs previous {e(range_key)}</div>"


def stat_cards(ctx: PageCtx, s: dict[str, Any], prev: dict[str, Any]) -> str:
    series = s.get("series") if isinstance(s.get("series"), dict) else {}
    subs = {
        "requests": _change(to_int(s.get("requests")), to_int(prev.get("requests")), ctx.range_key),
        "unique_ips": _change(to_int(s.get("unique_ips")), to_int(prev.get("unique_ips")),
                              ctx.range_key),
        "countries": "<div class=\"sub dim\">with a known location</div>",
        "flagged": "<div class=\"sub dim\">score 75 or higher</div>",
        "canary_replays": "<div class=\"sub dim\">fake keys used</div>",
        "login_attempts": (f"<div class=\"sub dim\" data-stat-sub=\"logins_locked\">"
                           f"{num(s.get('logins_locked'))} IPs locked</div>"),
    }
    cards = []
    for key, label, tone in STAT_CARDS:
        hot = " hot" if key == "flagged" and to_int(s.get(key)) else ""
        cards.append(
            f"<div class=\"stat{hot}\"><div class=\"lbl\">{label}</div>"
            f"<div class=\"val\" data-stat=\"{key}\">{num(s.get(key))}</div>{subs[key]}"
            f"{sparkline(series.get(key) or [], tone, key)}</div>")
    return (f"<section class=\"stats\" id=\"stats\" data-range=\"{e(ctx.range_key)}\">"
            f"{''.join(cards)}</section>")


def rules_panel(ctx: PageCtx) -> str:
    """What the requests in this range were trying to do."""
    known = rules_mod.load().rules
    rows = []
    for rid, n in ctx.store.rule_counts(ctx.since)[:15]:
        r = known.get(rid)
        if r:
            refs = " ".join(r["cve"] + r["cwe"] + r["attack"])
            rows.append(f"<tr><td class=\"mono dim\">{e(rid)}</td><td>{e(r['name'])}</td>"
                        f"<td class=\"mono small\">{e(refs)}</td><td class=\"num\">{num(n)}</td></tr>")
    table = ("<div class=\"table-wrap\"><table><thead><tr><th>Rule</th><th>Attempt</th><th>CVE, CWE, ATT&amp;CK</th>"
             f"<th>Requests</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
             if rows else empty("No rule matched in this range."))
    return panel("Attack attempts", table, f"<span class=\"dim small\">{e(ctx.range_key)}</span>")


def overview(ctx: PageCtx) -> bytes:
    from . import queries
    s = _summary(ctx)
    span = ctx.now - ctx.since
    prev = queries.summary(ctx.store, ctx.since - span, ctx.since) or {}
    points = queries.map_points(ctx.store, ctx.since) or []
    rows = queries.requests(ctx.store, 0, OVERVIEW_ROWS, {}) or []
    first_ip = str(pick(rows[0], "ip", "src_ip") or "") if rows else ""
    try:
        profile = queries.ip_profile(ctx.store, first_ip) if first_ip else None
    except ValueError:
        first_ip, profile = "", None
    side = (panel("Top countries", top_countries_block(s, ctx.range_key),
                  f"<span class=\"dim small\">{e(ctx.range_key)}</span>")
            + panel("Client mix", client_mix_block(s)))
    content = (
        stat_cards(ctx, s, prev)
        + f"<div class=\"grid2\">{map_block(ctx, points)}<div class=\"stack\">{side}</div></div>"
        + "<div class=\"grid2\">"
        + panel("Live requests", feed_table(rows, ctx.now, "", OVERVIEW_ROWS),
                "<span class=\"dim small\">click a row for the IP profile</span>")
        + ip_panel(profile, first_ip, ctx.now) + "</div>" + rules_panel(ctx))
    return layout(ctx, "/console", "Overview", content, ranged=True, live=True)


def _filter_form(params: Any) -> str:
    f = getattr(params, "filters", {}) or {}

    def select(name: str, label: str, options: list[tuple[str, str]]) -> str:
        opts = "".join(
            f"<option value=\"{e(v)}\"{' selected' if f.get(name, '') == v else ''}>{e(t)}</option>"
            for v, t in [("", "Any"), *options])
        return f"<label>{label}<select name=\"{name}\">{opts}</select></label>"

    def text(name: str, label: str, size: int, pattern: str, hint: str) -> str:
        return (f"<label>{label}<input type=\"text\" name=\"{name}\" maxlength=\"{size}\" "
                f"pattern=\"{pattern}\" placeholder=\"{hint}\" value=\"{e(f.get(name, ''))}\"></label>")

    return (
        "<form class=\"filters\" method=\"get\" action=\"/console/feed\">"
        + select("class", "Client", list(CLASS_LABELS.items()))
        + text("status", "Status", 3, "[0-9]{3}", "404")
        + text("method", "Method", 7, "[A-Z]{3,7}", "GET")
        + select("band", "AbuseIPDB", [("high", "High, 75 to 100"), ("medium", "Medium, 25 to 74"),
                                       ("low", "Low, under 25"), ("unknown", "Not checked")])
        + text("country", "Country", 2, "[A-Za-z]{2}", "US")
        + "<div class=\"filter-btns\"><button type=\"submit\" class=\"btn primary\">Apply</button>"
        + "<a class=\"btn\" href=\"/console/feed\">Clear</a></div></form>")


def feed(ctx: PageCtx) -> bytes:
    from . import queries
    filters = dict(getattr(ctx.params, "filters", {}) or {})
    before = to_int(getattr(ctx.params, "before", 0))
    rows = queries.requests(ctx.store, 0, FEED_LIMIT, dict(filters), before_id=before) or []
    query = urlencode(sorted(filters.items()))
    word = "older" if before else "newest"
    shown = (f"<span class=\"dim small\">{word} {num(len(rows))} matching requests"
             f"{', filtered' if filters else ''}</span>")
    pager = []
    if before:
        pager.append(f"<a class=\"btn\" href=\"/console/feed{'?' + e(query) if query else ''}\">"
                     "Newest</a>")
    if len(rows) >= FEED_LIMIT:
        oldest = min(to_int(pick(r, "id")) for r in rows)
        sep = "&amp;" if query else ""
        pager.append(f"<a class=\"btn\" href=\"/console/feed?{e(query)}{sep}before={oldest}\">"
                     "Older</a>")
    nav = f"<div class=\"btns pager\">{''.join(pager)}</div>" if pager else ""
    content = (panel("Filters", _filter_form(ctx.params))
               + panel("Requests", feed_table(rows, ctx.now, query, FEED_LIMIT, live=not before)
                       + nav, shown))
    return layout(ctx, "/console/feed", "Live feed", content, live=not before)


def map_page(ctx: PageCtx) -> bytes:
    from . import queries
    s = _summary(ctx)
    points = queries.map_points(ctx.store, ctx.since) or []
    rows = []
    for item in s.get("top_countries") or []:
        if isinstance(item, dict):
            code, name, n = item.get("code"), item.get("name"), to_int(item.get("count"))
        elif isinstance(item, (list, tuple)) and len(item) >= 3:
            code, name, n = item[0], item[1], to_int(item[2])
        else:
            continue
        link = (f"<a href=\"/console/feed?country={code}\">{e(name or code)}</a>"
                if isinstance(code, str) and CC_RE.match(code) else e(name or code or "Unknown"))
        rows.append(f"<tr><td>{cc_html(code)}</td><td>{link}</td><td class=\"mono num\">{num(n)}</td></tr>")
    table = (f"<div class=\"table-wrap\"><table class=\"feed\"><thead><tr><th>Code</th><th>Country</th>"
             f"<th class=\"num\">Requests</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
             if rows else empty("No located requests in this range."))
    content = (f"<div class=\"full\">{map_block(ctx, points)}</div>"
               + panel("Countries", table, f"<span class=\"dim small\">{e(ctx.range_key)}</span>"))
    return layout(ctx, "/console/map", "World map", content, ranged=True)


def ips(ctx: PageCtx) -> bytes:
    q = getattr(ctx.params, "q", "")
    where = "r.operator = 0 AND r.ts >= ?"
    args: list[Any] = [ctx.since]
    if q:
        where += f" AND {SRC} LIKE ?"
        args.append("%" + q + "%")  # q is hex digits, dots and colons only
    found = _q(ctx.store,
               f"SELECT {SRC} AS ip, COUNT(*) AS n, MIN(r.ts) AS first_seen, MAX(r.ts) AS last_seen, "  # nosec B608 - fixed names, values are bound
               "MAX(g.country_code) AS country_code, MAX(g.country_name) AS country_name, "
               "MAX(g.city) AS city, MAX(g.asn) AS asn, MAX(g.as_org) AS as_org, "
               f"MAX(i.score) AS score, MAX(i.isp) AS isp FROM requests r {JOINS} "
               f"WHERE {where} GROUP BY {SRC} ORDER BY n DESC, last_seen DESC LIMIT 200",
               tuple(args))
    body = "".join(
        f"<tr><td><a class=\"mono\" href=\"{e(ip_href(r['ip']))}\">{e(r['ip'])}</a></td>"
        f"<td>{cc_html(r.get('country_code'))} {e(place_text(r))}</td>"
        f"<td>{e(clip(network_text(r), 48))}</td><td>{score_html(r.get('score'))}</td>"
        f"<td class=\"mono num\">{num(r['n'])}</td>"
        f"<td class=\"mono dim\">{e(fmt_when(r['first_seen'], ctx.now))}</td>"
        f"<td class=\"mono dim\">{e(fmt_when(r['last_seen'], ctx.now))}</td></tr>"
        for r in found)
    table = (("<div class=\"table-wrap\"><table class=\"feed\"><thead><tr><th>IP</th><th>Location</th>"
              "<th>Network</th><th>AbuseIPDB</th><th class=\"num\">Requests</th><th>First seen</th>"
              f"<th>Last seen</th></tr></thead><tbody>{body}</tbody></table></div>")
             if found else empty("No source addresses match." if q else "No requests in this range."))
    extra = f"<span class=\"dim small\">matching {e(q)}</span>" if q else \
        f"<span class=\"dim small\">ranked by requests, {e(ctx.range_key)}</span>"
    return layout(ctx, "/console/ips", "IP intelligence", panel("Source addresses", table, extra),
                  ranged=True)


def _kv_list(items: list[tuple[Any, int]], mono: bool = True, limit: int = 15) -> str:
    if not items:
        return empty("Nothing recorded.")
    cls = " class=\"mono\"" if mono else ""
    return ("<table class=\"kv\"><tbody>"
            + "".join(f"<tr><td{cls}>{e(clip(v, 200))}</td><td class=\"mono num\">{num(n)}</td></tr>"
                      for v, n in items[:limit])
            + "</tbody></table>")


def ip_profile(ctx: PageCtx, ip: str) -> bytes:
    from . import queries
    p = queries.ip_profile(ctx.store, ip) or {}
    score = pick(p, "score", "abuse_score")
    b = band(score)
    reports = pick(p, "total_reports")
    tor = pick(p, "is_tor")
    white = pick(p, "is_whitelisted")
    checked = pick(p, "checked_at")
    intel_rows = [
        ("Confidence", f"{to_int(score)} of 100" if b != "unknown" else "not checked yet"),
        ("Reports", f"{num(reports)} from {num(pick(p, 'distinct_users'))} users"
         if reports is not None else ""),
        ("Last reported", pick(p, "last_reported") or ""),
        ("ISP", pick(p, "isp") or ""), ("Usage", pick(p, "usage_type") or ""),
        ("Domain", pick(p, "domain") or ""),
        ("Tor exit", "yes" if tor else ("no" if tor is not None else "")),
        ("Allow listed", "yes" if white else ("no" if white is not None else "")),
        ("Checked", fmt_time(checked, date=True) + " UTC" if checked else ""),
    ]
    geo_rows = [
        ("Place", (place_text(p) + " (approx.)") if place_text(p) else "unknown"),
        ("Coordinates", _coords(p)), ("Network", network_text(p)),
        ("Seen here", _seen_text(p, ctx.now)),
        ("Canary replays", num(p.get("canary_replays")) if to_int(p.get("canary_replays")) else ""),
        ("Login attempts", num(p.get("login_attempts")) if to_int(p.get("login_attempts")) else ""),
    ]
    dl1 = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in intel_rows if v)
    dl2 = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in geo_rows if v)
    head = (
        f"<section class=\"panel profile-head\"><div class=\"gauge\">{gauge(score)}<div>"
        f"<div class=\"val b-{b}\">{e(to_int(score)) if b != 'unknown' else 'n/a'}</div>"
        "<div class=\"dim small\">AbuseIPDB confidence</div></div></div>"
        f"<div><h2 class=\"mono\">{e(ip)} {cc_html(pick(p, 'country_code', 'cc'))}</h2>"
        f"<p class=\"dim\">{e(BAND_LABELS[b] if b != 'unknown' else 'No AbuseIPDB result yet')}</p>"
        "</div></section>")
    series = pick(p, "series", "timeline")
    if isinstance(series, dict):
        series = series.get("requests") or next(iter(series.values()), [])
    timeline = (sparkline(series, "primary", "ip") if isinstance(series, (list, tuple)) and series
                else empty("No timeline."))
    fps: list[tuple[Any, int]] = []
    for key, tag in (("ja4", "JA4"), ("ja4s", "JA4"), ("ja3", "JA3"), ("ja3_hash", "JA3"),
                     ("ja3s", "JA3"), ("fingerprints", "")):
        v = p.get(key)
        if isinstance(v, (list, tuple, dict)):
            fps += [((tag + " " + str(val)).strip(), n) for val, n in pairs(v)]
        elif isinstance(v, str) and v:
            fps.append((tag + " " + v, 0))
    reqs = p.get("requests") if isinstance(p.get("requests"), list) else (
        p.get("recent") if isinstance(p.get("recent"), list) else [])
    rows = [dict(r, src_ip=r.get("src_ip") or ip) for r in reqs if isinstance(r, dict)]
    content = (
        head
        + "<div class=\"grid3\">"
        + panel("AbuseIPDB", f"<dl>{dl1}</dl>")
        + panel("Location and network", f"<dl>{dl2}</dl>")
        + panel("Requests over time", timeline) + "</div>"
        + "<div class=\"grid3\">"
        + panel("Top paths", _kv_list(pairs(pick(p, "top_paths", "paths"))))
        + panel("User agents", _kv_list(pairs(pick(p, "user_agents", "uas")), mono=False))
        + panel("TLS fingerprints", _kv_list(fps)) + "</div>"
        + (panel("Usernames tried", _kv_list(pairs(p.get("usernames"))))
           if p.get("usernames") else "")
        + panel("All requests", feed_table(rows, ctx.now, "", len(rows), live=False),
                f"<a class=\"small\" href=\"/console/ips?q={quote(ip, safe='')}\">other addresses like this</a>"))
    return layout(ctx, "/console/ips", "IP profile", content)


def _coords(p: dict[str, Any]) -> str:
    lat, lon = pick(p, "lat", "latitude"), pick(p, "lon", "longitude")
    try:
        return f"{float(lat):.1f}, {float(lon):.1f}"
    except (TypeError, ValueError):
        return ""


def canaries(ctx: PageCtx) -> bytes:
    found = _q(ctx.store,
               "SELECT r.id, r.ts, r.src_ip, r.method, r.path, r.canary_label, "  # nosec B608 - fixed names, values are bound
               "r.ua_class, r.status, g.country_code AS country_code, g.city AS city, "
               "g.country_name AS country_name, g.asn AS asn, g.as_org AS as_org, i.score AS score "
               f"FROM requests r {JOINS} "
               "WHERE r.operator = 0 AND r.canary IS NOT NULL AND r.canary != '' AND r.ts >= ? "
               "ORDER BY r.id DESC LIMIT 200", (ctx.since,))
    body = []
    for r in found:
        label = r.get("canary_label") or ""
        src = SECRET_SOURCES.get(label, "")
        key = (f"<span class=\"mono\">{e(label) or 'unknown'}</span>"
               f"<div class=\"dim small\">{('handed out by ' + e(src)) if src else ''}</div>")
        body.append(
            f"<tr data-ip=\"{e(r['src_ip'])}\"><td class=\"mono dim\">{e(fmt_when(r['ts'], ctx.now))}</td>"
            f"<td>{key}</td><td>{method_html(r.get('method'))} "
            f"<span class=\"mono path\">{e(clip(r.get('path'), 120))}</span></td>"
            f"<td>{cc_html(r.get('country_code'))} <a class=\"mono\" href=\"{e(ip_href(r['src_ip']))}\">"
            f"{e(r['src_ip'])}</a><div class=\"dim small\">{e(clip(network_text(r), 48))}</div></td>"
            f"<td>{class_html(r.get('ua_class'))}</td><td>{score_html(r.get('score'))}</td>"
            f"{status_html(r.get('status'))}</tr>")
    table = (("<div class=\"table-wrap\"><table class=\"feed\"><thead><tr><th>When</th><th>Fake key</th>"
              "<th>Used at</th><th>By</th><th>Client</th><th>AbuseIPDB</th><th>Status</th></tr></thead>"
              f"<tbody>{''.join(body)}</tbody></table></div>")
             if body else empty("No canary replays in this range. Every fake key the decoys hand out "
                                "is watched; a replay shows up here."))
    intro = ("<p class=\"dim intro\">The decoys hand out made-up keys that work nowhere. A request that sends "
             "one back means someone harvested it and tried it.</p>")
    return layout(ctx, "/console/canaries", "Canaries",
                  intro + panel("Replays", table, f"<span class=\"dim small\">{num(len(found))}</span>"),
                  ranged=True)


def logins(ctx: PageCtx) -> bytes:
    from .queries import _OPERATOR_IPS  # the operator's own sign-ins stay out
    s = _summary(ctx)
    not_op = ("CASE WHEN src_ip LIKE '::ffff:%.%' THEN substr(src_ip, 8) ELSE src_ip END "
              "NOT IN " + _OPERATOR_IPS)
    users = _q(ctx.store,
               "SELECT attempted_user AS u, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips "  # nosec B608 - fixed names, values are bound
               "FROM requests WHERE operator = 0 AND " + not_op + " AND attempted_user IS NOT NULL "
               "AND attempted_user != '' AND auth != 'ok' AND ts >= ? "
               "GROUP BY attempted_user ORDER BY n DESC LIMIT 50", (ctx.since,))
    recent = _q(ctx.store,
                f"SELECT r.ts, {SRC} AS src_ip, r.method, r.route, r.attempted_user, r.status, "  # nosec B608 - fixed names, values are bound
                f"r.auth, r.ua_class FROM requests r WHERE r.operator = 0 AND {LOGIN_SQL} "
                "AND " + not_op + " AND r.ts >= ? ORDER BY r.id DESC LIMIT 100", (ctx.since,))
    locks = _q(ctx.store, "SELECT scope, subject, until FROM lockouts WHERE until > ? "
                          "ORDER BY until DESC LIMIT 100", (ctx.now,))
    cards = (
        "<section class=\"stats stats3\">"
        f"<div class=\"stat\"><div class=\"lbl\">Login attempts</div><div class=\"val\">"
        f"{num(s.get('login_attempts'))}</div><div class=\"sub dim\">in the last {e(ctx.range_key)}</div></div>"
        f"<div class=\"stat\"><div class=\"lbl\">Usernames tried</div><div class=\"val\">{num(len(users))}"
        "</div><div class=\"sub dim\">passwords are never stored</div></div>"
        f"<div class=\"stat\"><div class=\"lbl\">Locked now</div><div class=\"val\">{num(len(locks))}</div>"
        f"<div class=\"sub dim\">{num(s.get('logins_locked'))} refused with 429 in range</div></div></section>")
    user_table = (("<table class=\"kv\"><thead><tr><th>Username</th><th class=\"num\">Tries</th>"
                   "<th class=\"num\">IPs</th></tr></thead><tbody>"
                   + "".join(f"<tr><td class=\"mono\">{e(clip(u['u'], 64))}</td><td class=\"mono num\">"
                             f"{num(u['n'])}</td><td class=\"mono num\">{num(u['ips'])}</td></tr>"
                             for u in users) + "</tbody></table>")
                  if users else empty("No usernames tried in this range."))
    lock_rows = []
    for lk in locks:
        who = ("<a class=\"mono\" href=\"" + e(ip_href(lk["subject"])) + "\">" + e(lk["subject"]) + "</a>"
               if lk["scope"] == "ip" else "operator account")
        lock_rows.append(f"<tr><td>{who}</td><td class=\"mono dim\">until "
                         f"{e(fmt_time(lk['until'], date=True))} UTC</td></tr>")
    lock_table = ("<table class=\"kv\"><tbody>" + "".join(lock_rows) + "</tbody></table>"
                  if lock_rows else empty("Nothing is locked out right now."))
    rec_rows = "".join(
        f"<tr><td class=\"mono dim\">{e(fmt_when(r['ts'], ctx.now))}</td>"
        f"<td><a class=\"mono\" href=\"{e(ip_href(r['src_ip']))}\">{e(r['src_ip'])}</a></td>"
        f"<td>{method_html(r.get('method'))} <span class=\"mono path\">{e(clip(r.get('route'), 60))}</span></td>"
        f"<td class=\"mono\">{e(clip(r.get('attempted_user'), 64))}</td>"
        f"<td>{PILLS.get(r.get('auth'), '')}"
        f"{class_html(r.get('ua_class'))}</td>{status_html(r.get('status'))}</tr>"
        for r in recent)
    rec_table = (("<div class=\"table-wrap\"><table class=\"feed\"><thead><tr><th>Time</th><th>Source</th>"
                  "<th>Target</th><th>Username</th><th>Client</th><th>Status</th></tr></thead>"
                  f"<tbody>{rec_rows}</tbody></table></div>")
                 if recent else empty("No login attempts in this range."))
    content = (cards + "<div class=\"grid2 even\">" + panel("Usernames tried", user_table)
               + panel("Locked out", lock_table) + "</div>" + panel("Recent attempts", rec_table))
    return layout(ctx, "/console/logins", "Login attempts", content, ranged=True)


def _status_rows(status: dict[str, Any]) -> list[tuple[str, str]]:
    """Display rows from intel.status(); never anything that could be the key."""
    names = {"state": "State", "set_on": "Key set on", "ends_in": "Key ends in", "last4": "Key ends in",
             "checks_today": "Checks today", "used_today": "Checks today", "budget": "Daily budget",
             "last_run": "Last run", "last_error": "Last error", "results": "Results stored",
             "updated": "Updated", "checked_at": "Checked at"}
    out = []
    not_configured = str((status or {}).get("state") or "not_configured") == "not_configured"
    for k, v in (status or {}).items():
        if not isinstance(k, str) or k.lower() in ("key", "api_key", "apikey", "secret", "token"):
            continue
        if isinstance(v, (dict, list, tuple, bytes, bytearray)) or v is None or v == "":
            continue
        if k in ("key_saved_at", "last_run", "set_on", "updated", "checked_at"):
            text = "never" if not v else (fmt_time(v, date=True)[:-3] + " UTC" if fmt_time(v) else str(v)[:200])
        elif k in ("budget", "checks_today", "used_today") and not v and not_configured:
            continue
        else:
            text = str(v)[:200]
        out.append((names.get(k, k.replace("_", " ").capitalize()), text))
    return out


STATE_TEXT = {"valid": ("ok", "Key valid"), "key_rejected": ("bad", "Key rejected"),
              "not_configured": ("idle", "Not configured"), "pending": ("warn", "Checking the key"),
              "rate_limited": ("warn", "Rate limited, waiting")}


def integrations(ctx: PageCtx, error: str = "") -> bytes:
    from .. import intel
    try:
        status = intel.status(ctx.store) or {}
    except Exception:  # noqa: BLE001 - the page must render even with no status yet
        status = {}
    state = str(status.get("state") or "not_configured")
    tone, label = STATE_TEXT.get(state, ("idle", state.replace("_", " ").capitalize()))
    rows = _status_rows(status)
    dl = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in rows)
    done = getattr(ctx.params, "done", "")
    notice = {"saved": "Key saved. The lookup function checks it within a minute; this page "
                       "shows the result.",
              "removed": "Key removed. Lookups stop at the next run."}.get(done, "")
    msgs = ""
    if notice:
        msgs += f"<p class=\"notice ok\" role=\"status\">{e(notice)}</p>"
    if error:
        msgs += f"<p class=\"notice bad\" role=\"alert\">{e(error)}</p>"
    enabled = bool(getattr(ctx.cfg, "intel_enabled", False))
    deploy_note = "" if enabled else (
        "<p class=\"notice warn\">The lookup function is not deployed with this stack, so a saved "
        "key is kept but not used. Deploy without <span class=\"mono\">--no-abuseipdb</span> to "
        "turn lookups on.</p>")
    form = (
        "<form class=\"keyform\" method=\"post\" action=\"/console/integrations\" autocomplete=\"off\">"
        f"<input type=\"hidden\" name=\"csrf\" value=\"{e(ctx.csrf)}\">"
        "<label for=\"abuse-key\">AbuseIPDB API key</label>"
        "<input id=\"abuse-key\" type=\"password\" name=\"key\" maxlength=\"128\" required "
        "autocomplete=\"off\" spellcheck=\"false\">"
        "<p class=\"dim small\">Stored only in your bucket, encrypted at rest, read only by the lookup "
        "function. It is never shown again, logged or kept in the capture database.</p>"
        "<button type=\"submit\" class=\"btn primary\">Save key</button></form>"
        "<form class=\"keyform\" method=\"post\" action=\"/console/integrations/remove\">"
        f"<input type=\"hidden\" name=\"csrf\" value=\"{e(ctx.csrf)}\">"
        "<button type=\"submit\" class=\"btn danger\">Remove key</button></form>")
    status_body = (f"<p><span class=\"pill {tone}\">{e(label)}</span></p>"
                   + (f"<dl>{dl}</dl>" if dl else empty("No status reported yet.")))
    about = ("<p class=\"dim\">Reputation lookups run outside the honeypot in a small AWS Lambda "
             "function on a five minute schedule, inside the always free allowance. The honeypot "
             "itself never talks to AbuseIPDB; it only reads results from its bucket. Nothing is "
             "ever reported to AbuseIPDB.</p>")
    content = (msgs + deploy_note + "<div class=\"grid2 even\">"
               + panel("AbuseIPDB", about + form)
               + panel("Status", status_body) + "</div>")
    return layout(ctx, "/console/integrations", "Integrations", content)


def checks_panel(ctx: PageCtx) -> str:
    """The sensor's checks of itself, and the records it holds back."""
    sc = getattr(ctx.app, "selfcheck", None)
    rows = [(name, "passed" if c["ok"] else "failed", fmt_when(c["at"], ctx.now))
            for name, c in sorted((sc.own if sc else {}).items())]
    if sc and sc.result:
        rows.append(("self-test from outside", str(sc.result.get("state", ""))[:20],
                     fmt_when(sc.last_pass, ctx.now) if sc.last_pass else "never passed"))
    body = "".join(f"<dt>{e(a)}</dt><dd>{e(b)}, {e(c)}</dd>" for a, b, c in rows)
    held = "".join(f"<dt>{e(h)}</dt><dd>{num(n)}</dd>" for h, n in ctx.store.held_counts())
    return ("<div class=\"grid2 even\">"
            + panel("Checks", f"<dl class=\"wide\">{body}</dl>" if body else empty("No check has run yet."))
            + panel("Held records", "<p class=\"dim\">These failed a check. They stay here with the reason and are "
                    "never reported.</p>" + (f"<dl class=\"wide\">{held}</dl>" if held else empty("None.")))
            + "</div>")


def settings(ctx: PageCtx) -> bytes:
    cfg = ctx.cfg
    g = lambda name, default="": getattr(cfg, name, default)  # noqa: E731
    rows = [
        ("Target", g("target")),
        ("Environment", g("env")),
        ("Site name", ctx.app.persona.site if hasattr(ctx.app, "persona") else g("site_name")),
        ("Region", g("region")),
        ("Instance", g("instance_id")),
        ("Release", _version()),
        ("Log destination", g("log_destination")),
        ("Central account", g("central_account_id") if g("log_destination") in ("central", "both") else ""),
        ("Central region", g("central_region") if g("log_destination") in ("central", "both") else ""),
        ("Capture bucket", g("regional_bucket")),
        (
            "Retention",
            (f"{num(g('max_db_age_days', 0))} days or {num(g('max_db_rows', 0))} rows, whichever comes first"),
        ),
        ("Export interval", f"{num(g('export_interval', 0))} s"),
        ("Location database", "installed" if g("geo_city_db") else "not installed"),
        ("Network database", "installed" if g("geo_asn_db") else "not installed"),
        ("AbuseIPDB lookups", "deployed" if g("intel_enabled", False) else "not deployed"),
        ("Default time range", "24h"),
    ]
    try:
        info = ctx.app.info() or {}
    except Exception:  # noqa: BLE001
        info = {}
    dl = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in rows if v not in ("", None))
    dl2 = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in info.items())
    note = ("<p class=\"dim\">Settings are read only. Change them by deploying again with new "
            "options; every change replaces the instance and history is restored from the "
            "bucket.</p>")
    content = ("<div class=\"grid2 even\">" + panel("Configuration", note + f"<dl class=\"wide\">{dl}</dl>")
               + panel("Runtime", f"<dl class=\"wide\">{dl2}</dl>" if dl2 else empty("No runtime data."))
               + "</div>" + checks_panel(ctx))
    return layout(ctx, "/console/settings", "Settings", content)


def error_page(ctx: PageCtx) -> bytes:
    """Shown when a page fails: the layout and a plain message, nothing else."""
    body = panel("Something went wrong",
                 empty("This page could not be built. The error is in the instance log; "
                       "the other pages still work."))
    return layout(ctx, "", "Error", body)

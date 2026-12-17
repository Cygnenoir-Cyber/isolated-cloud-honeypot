"""Public decoy site ("Modern SaaS"): landing, pricing, docs, status and login.

Everything here is served without an operator session, so it never contains
the project's real name, and never echoes a value taken from a request. No
scripts and no inline style attributes: one stylesheet at /static/app.css.
"""

from __future__ import annotations

import html
from typing import List, Tuple

CSS = b"""
:root { --fg: #0f172a; --muted: #64748b; --bg: #ffffff; --soft: #f6f7fb;
  --line: #e6e8ef; --accent: #4f46e5; --accent2: #7c3aed; --ok: #059669; }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  color: var(--fg); background: var(--bg); }
a { color: var(--accent); text-decoration: none; }
.wrap { max-width: 1040px; margin: 0 auto; padding: 0 24px; }
.nav { border-bottom: 1px solid var(--line); background: #fff; }
.nav .wrap { display: flex; align-items: center; gap: 28px; height: 64px; }
.logo { display: flex; align-items: center; gap: 8px; font-weight: 700; color: var(--fg); }
.logo i { width: 22px; height: 22px; border-radius: 6px; display: inline-block;
  background: linear-gradient(135deg, var(--accent), var(--accent2)); }
.links { display: flex; gap: 22px; flex: 1; }
.links a { color: var(--muted); font-weight: 500; }
.links a:hover { color: var(--fg); }
.actions { display: flex; gap: 10px; align-items: center; }
.btn { display: inline-block; padding: 8px 16px; border-radius: 8px; font-weight: 600;
  border: 1px solid var(--line); color: var(--fg); background: #fff; font: inherit;
  font-weight: 600; cursor: pointer; }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn.big { padding: 12px 22px; font-size: 16px; }
.hero { background: linear-gradient(180deg, #eef0ff 0%, #ffffff 100%); padding: 64px 0 48px; }
.hero .wrap { display: grid; grid-template-columns: 1.1fr 1fr; gap: 40px; align-items: center; }
.badge { display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 13px;
  font-weight: 600; color: var(--accent); background: #e0e7ff; margin-bottom: 16px; }
h1 { font-size: 44px; line-height: 1.1; margin: 0 0 16px; letter-spacing: -0.02em; }
h1 span { background: linear-gradient(90deg, var(--accent), var(--accent2));
  -webkit-background-clip: text; background-clip: text; color: transparent; }
h2 { font-size: 28px; margin: 0 0 12px; letter-spacing: -0.01em; }
h3 { font-size: 17px; margin: 0 0 6px; }
.lead { color: var(--muted); font-size: 18px; max-width: 520px; }
.row { display: flex; gap: 12px; margin: 24px 0 10px; flex-wrap: wrap; }
.small { color: var(--muted); font-size: 13px; }
.code { background: #0f172a; border-radius: 12px; padding: 14px 18px; color: #e2e8f0; }
.code .dots { display: flex; gap: 6px; margin-bottom: 10px; }
.code .dots i { width: 10px; height: 10px; border-radius: 50%; background: #334155; }
pre, code { font: 13px/1.6 ui-monospace, SFMono-Regular, Consolas, monospace; }
pre { margin: 0; overflow-x: auto; }
.code .c { color: #94a3b8; }
.code .k { color: #a5b4fc; }
.code .s { color: #6ee7b7; }
.code .n { color: #fcd34d; }
.logos { padding: 28px 0; border-bottom: 1px solid var(--line); }
.logos .wrap { display: flex; align-items: center; gap: 32px; flex-wrap: wrap; color: var(--muted); }
.logos b { color: #94a3b8; font-size: 17px; }
.section { padding: 56px 0; }
.soft { background: var(--soft); }
.grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 20px; }
.card { background: #fff; border: 1px solid var(--line); border-radius: 12px; padding: 24px; }
.card p { color: var(--muted); margin: 0; }
.tier .price { font-size: 34px; font-weight: 700; margin: 6px 0 10px; }
.tier ul { list-style: none; padding: 0; margin: 12px 0 20px; color: var(--muted); }
.tier li { padding: 3px 0; }
.tier.pop { border-color: var(--accent); }
.status-banner { background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0;
  border-radius: 12px; padding: 18px 22px; font-weight: 600; margin-bottom: 20px; }
.comp { display: flex; justify-content: space-between; padding: 14px 0;
  border-bottom: 1px solid var(--line); }
.comp .up { color: var(--ok); font-weight: 600; }
.page { padding: 48px 0; }
.page h1 { font-size: 34px; }
.page pre { background: #0f172a; color: #e2e8f0; border-radius: 12px; padding: 16px; }
form.login { max-width: 380px; }
label { display: block; font-weight: 600; margin-top: 14px; }
.hint { color: var(--muted); font-size: 13px; font-weight: 400; }
input[type=text], input[type=password] { width: 100%; padding: 10px 12px; margin-top: 4px;
  border: 1px solid var(--line); border-radius: 8px; font: inherit; color: var(--fg);
  background: #fff; }
form.login button { margin-top: 18px; width: 100%; }
.error { color: #dc2626; margin-top: 12px; }
footer { border-top: 1px solid var(--line); padding: 32px 0; color: var(--muted); font-size: 14px; }
footer .wrap { display: flex; justify-content: space-between; gap: 20px; flex-wrap: wrap; }
footer a { color: var(--muted); margin-right: 18px; }
@media (max-width: 760px) { .hero .wrap { grid-template-columns: 1fr; } h1 { font-size: 34px; }
  .links { display: none; } }
"""


def _page(site: str, title: str, body: str, wide: bool = False) -> bytes:
    s = html.escape(site)
    t = html.escape(title)
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{t} | {s}</title><link rel=\"stylesheet\" href=\"/static/app.css\">"
        "</head><body>"
        "<header class=\"nav\"><div class=\"wrap\">"
        f"<a class=\"logo\" href=\"/\"><i></i>{s}</a>"
        "<nav class=\"links\"><a href=\"/\">Product</a><a href=\"/pricing\">Pricing</a>"
        "<a href=\"/docs\">Docs</a><a href=\"/status\">Status</a></nav>"
        "<div class=\"actions\"><a href=\"/login\">Sign in</a>"
        "<a class=\"btn primary\" href=\"/login\">Get an API key</a></div>"
        "</div></header>"
        f"{body}"
        "<footer><div class=\"wrap\">"
        f"<div>&copy; 2026 {s}, Inc.</div>"
        "<div><a href=\"/\">About</a><a href=\"/\">Careers</a><a href=\"/\">Security</a>"
        "<a href=\"/\">Privacy</a><a href=\"/\">Terms</a></div>"
        "</div></footer></body></html>"
    ).encode("utf-8")


def landing(site: str) -> bytes:
    return _page(site, "Market and logistics data", """
<section class="hero"><div class="wrap">
<div>
<div class="badge">New: streaming webhooks for shipment events</div>
<h1>Market and logistics data, <span>one clean API.</span></h1>
<p class="lead">Prices, shipments and supplier records from 40 sources, normalised and
delivered in under 200 ms. Built for teams that would rather ship features than parsers.</p>
<div class="row"><a class="btn primary big" href="/login">Start free</a>
<a class="btn big" href="/docs">Read the docs</a></div>
<div class="small">Free for 10,000 calls a month. No card needed.</div>
</div>
<div class="code"><div class="dots"><i></i><i></i><i></i></div><pre><span class="c">$</span> curl https://api.example.com/v1/prices \\
    -H "Authorization: Bearer YOUR_API_KEY" \\
    -d symbol=COPPER

<span class="c">{</span>
  <span class="k">"symbol"</span>: <span class="s">"COPPER"</span>,
  <span class="k">"price"</span>: <span class="n">9412.50</span>,
  <span class="k">"currency"</span>: <span class="s">"USD"</span>,
  <span class="k">"as_of"</span>: <span class="s">"2026-12-17T11:42:07Z"</span>
<span class="c">}</span></pre></div>
</div></section>
<section class="logos"><div class="wrap"><span>Trusted by data teams at</span>
<b>Halvard</b><b>Kestrel Freight</b><b>Orbis Labs</b><b>Northline</b><b>Meridian Ag</b>
</div></section>
<section class="section"><div class="wrap grid3">
<div class="card"><h3>One schema</h3><p>Every source mapped to the same fields, with provenance on each record.</p></div>
<div class="card"><h3>Fast by default</h3><p>Edge caches in 12 regions and a p95 under 200 ms.</p></div>
<div class="card"><h3>Audit ready</h3><p>SOC 2 Type II, SSO, scoped keys and a full access log.</p></div>
</div></section>""")


_TIERS: List[Tuple[str, str, str, Tuple[str, ...], bool]] = [
    ("Free", "$0", "For trying things out", ("10,000 calls a month", "3 data sources",
                                              "Community support"), False),
    ("Team", "$149", "per month, for production use", ("2 million calls a month",
                                                       "All 40 sources", "Streaming webhooks",
                                                       "Email support"), True),
    ("Enterprise", "Custom", "for regulated and large teams", ("Unlimited calls", "SSO and SCIM",
                                                               "Private regions", "99.99% SLA"),
     False),
]


def pricing(site: str) -> bytes:
    cards = []
    for name, price, sub, feats, pop in _TIERS:
        items = "".join(f"<li>{html.escape(f)}</li>" for f in feats)
        cls = "card tier pop" if pop else "card tier"
        btn = "btn primary" if pop else "btn"
        label = "Contact sales" if name == "Enterprise" else "Get started"
        cards.append(
            f"<div class=\"{cls}\"><h3>{html.escape(name)}</h3>"
            f"<div class=\"price\">{html.escape(price)}</div>"
            f"<div class=\"small\">{html.escape(sub)}</div><ul>{items}</ul>"
            f"<a class=\"{btn}\" href=\"/login\">{label}</a></div>")
    return _page(site, "Pricing", f"""
<section class="section"><div class="wrap">
<h1>Simple, usage based pricing</h1>
<p class="lead">Start free and move up when your traffic does. Every plan includes the full API.</p>
<div class="grid3">{''.join(cards)}</div>
</div></section>""")


def docs(site: str) -> bytes:
    return _page(site, "API reference", """
<section class="page"><div class="wrap">
<h1>API reference</h1>
<p class="lead">Base URL: this host. Authenticate with a bearer token from
<code>POST /api/v1/auth/login</code>. The machine-readable spec is at
<a href="/openapi.json">/openapi.json</a>.</p>
<pre>GET  /api/v1/status
POST /api/v1/auth/login        {"username": "...", "password": "..."}
GET  /api/v1/users             Authorization: Bearer YOUR_API_KEY
GET  /api/v1/users/{id}
GET  /api/v1/keys
POST /api/v1/admin/export
POST /graphql</pre>
<p>Rate limits apply per key. Tokens expire after 15 minutes.</p>
</div></section>""")


def status(site: str) -> bytes:
    comps = ["REST API", "GraphQL", "Webhooks", "Dashboard", "Data pipeline"]
    rows = "".join(
        f"<div class=\"comp\"><span>{html.escape(c)}</span><span class=\"up\">Operational</span></div>"
        for c in comps)
    return _page(site, "Status", f"""
<section class="page"><div class="wrap">
<h1>System status</h1>
<div class="status-banner">All systems operational</div>
{rows}
<p class="small">Uptime over the last 90 days: 99.98%.</p>
</div></section>""")


def login(site: str, csrf: str, error: bool = False, notice: str = "") -> bytes:
    err = "<p class=\"error\">Invalid username or password.</p>" if error else ""
    note = f"<p class=\"error\">{html.escape(notice)}</p>" if notice else ""
    return _page(site, "Sign in", f"""
<section class="page"><div class="wrap">
<h1>Sign in</h1>
<form class="login" method="post" action="/login" autocomplete="off">
<input type="hidden" name="csrf" value="{html.escape(csrf)}">
<label for="u">Username</label>
<input id="u" type="text" name="username" maxlength="32" autocomplete="username" required>
<label for="p">Password <span class="hint">(8 to 16 characters)</span></label>
<input id="p" type="password" name="password" autocomplete="current-password" required>
<button class="btn primary" type="submit">Sign in</button>
{err}{note}
</form>
</div></section>""")


def simple(site: str, title: str, text: str) -> bytes:
    return _page(site, title,
                 f"<section class=\"page\"><div class=\"wrap\"><h1>{html.escape(title)}</h1>"
                 f"<p>{html.escape(text)}</p></div></section>")

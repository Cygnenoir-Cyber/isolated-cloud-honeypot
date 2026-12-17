"""The public decoy site: the shared stylesheet and the HTML pages
(/, /pricing, /docs, /status, /login).

Nothing here ever includes a value taken from an anonymous request, and no
public page may contain the words honeypot or Cygne or any console asset path.
"""

from __future__ import annotations

import html

CSS = b"""
:root { color-scheme: light dark; --fg: #1d2330; --muted: #5b6475; --bg: #f6f7f9;
  --card: #ffffff; --line: #d9dde5; --accent: #2b59c3; }
@media (prefers-color-scheme: dark) { :root { --fg: #e6e8ee; --muted: #9aa3b5;
  --bg: #12151b; --card: #1a1f28; --line: #2b3240; --accent: #7aa2ff; } }
* { box-sizing: border-box; }
body { margin: 0; font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
  color: var(--fg); background: var(--bg); }
header, main, footer { max-width: 960px; margin: 0 auto; padding: 16px 24px; }
header { display: flex; justify-content: space-between; align-items: center; }
header a, footer a { color: var(--muted); text-decoration: none; margin-left: 16px; }
.brand { font-weight: 650; color: var(--fg); margin-left: 0; }
h1 { font-size: 30px; line-height: 1.2; margin: 24px 0 8px; }
h2 { font-size: 18px; margin: 28px 0 8px; }
p.lead { color: var(--muted); font-size: 17px; max-width: 640px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 16px; }
form.login { max-width: 360px; }
label { display: block; font-weight: 600; margin-top: 12px; }
.hint { color: var(--muted); font-size: 13px; font-weight: 400; }
input[type=text], input[type=password] { width: 100%; padding: 8px 10px; margin-top: 4px;
  border: 1px solid var(--line); border-radius: 6px; background: var(--card); color: var(--fg);
  font: inherit; }
button { margin-top: 16px; padding: 8px 16px; border: 0; border-radius: 6px;
  background: var(--accent); color: #fff; font: inherit; font-weight: 600; cursor: pointer; }
.error { color: #c0392b; margin-top: 12px; }
code, pre { font: 13px/1.5 ui-monospace, SFMono-Regular, Consolas, monospace; }
pre { background: var(--card); border: 1px solid var(--line); border-radius: 8px;
  padding: 12px; overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td { text-align: left; padding: 4px 8px; border-bottom: 1px solid var(--line);
  vertical-align: top; word-break: break-all; }
th { color: var(--muted); font-weight: 600; }
.num { font-size: 26px; font-weight: 650; }
footer { color: var(--muted); font-size: 13px; }
"""


def _page(site: str, title: str, body: str) -> bytes:
    s = html.escape(site)
    t = html.escape(title)
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{t} | {s}</title><link rel=\"stylesheet\" href=\"/static/app.css\">"
        "</head><body><header>"
        f"<a class=\"brand\" href=\"/\">{s}</a><nav><a href=\"/docs\">API</a>"
        "<a href=\"/login\">Sign in</a></nav></header>"
        f"<main>{body}</main><footer>{s}. All systems nominal.</footer></body></html>"
    ).encode("utf-8")


def landing(site: str) -> bytes:
    s = html.escape(site)
    return _page(site, "Home", f"""
<h1>Operational data, one secure exchange.</h1>
<p class="lead">{s} moves telemetry, ledgers and partner records between
your services with signed requests, per-tenant keys and full audit trails.</p>
<div class="grid">
<div class="card"><h2>REST API</h2><p>Versioned JSON endpoints for users, keys
and exports. See the <a href="/docs">API reference</a>.</p></div>
<div class="card"><h2>GraphQL</h2><p>One endpoint at <code>/graphql</code> for
dashboards and reporting tools.</p></div>
<div class="card"><h2>Operator console</h2><p>Restricted to operators.
<a href="/login">Sign in</a>.</p></div>
</div>""")


def docs(site: str) -> bytes:
    return _page(site, "API reference", """
<h1>API reference</h1>
<p class="lead">Base URL: this host. Authenticate with a bearer token from
<code>POST /api/v1/auth/login</code>. The machine-readable spec is at
<a href="/openapi.json">/openapi.json</a>.</p>
<pre>GET  /api/v1/status
POST /api/v1/auth/login        {"username": "...", "password": "..."}
GET  /api/v1/users             Authorization: Bearer &lt;token&gt;
GET  /api/v1/users/{id}
GET  /api/v1/keys
POST /api/v1/admin/export
POST /graphql</pre>
<p>Rate limits apply per token. Tokens expire after 15 minutes.</p>""")


def login(site: str, csrf: str, error: bool = False, notice: str = "") -> bytes:
    err = "<p class=\"error\">Invalid username or password.</p>" if error else ""
    note = f"<p class=\"error\">{html.escape(notice)}</p>" if notice else ""
    return _page(site, "Sign in", f"""
<h1>Operator sign in</h1>
<form class="login" method="post" action="/login" autocomplete="off">
<input type="hidden" name="csrf" value="{html.escape(csrf)}">
<label for="u">Username</label>
<input id="u" type="text" name="username" maxlength="32" autocomplete="username" required>
<label for="p">Password <span class="hint">(8 to 16 characters)</span></label>
<input id="p" type="password" name="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
{err}{note}
</form>""")


def simple(site: str, title: str, text: str) -> bytes:
    return _page(site, title, f"<h1>{html.escape(title)}</h1><p>{html.escape(text)}</p>")


def pricing(site: str) -> bytes:
    return simple(site, "Pricing", "Plans for every team. Contact sales for a quote.")


def status(site: str) -> bytes:
    return simple(site, "Status", "All systems operational.")

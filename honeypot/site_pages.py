"""Public decoy site: landing, pricing, docs, status and login.

Everything here is served without an operator session, so it never contains
the project's real name, and never echoes a value taken from a request. No
scripts and no inline style attributes: one stylesheet at the persona's own
path. Names, sentences, class names, colours, spacing and order all come
from the persona. Literal runs between two generated words are kept short:
tests/test_persona.py compares pairs of installs for shared strings.
"""

from __future__ import annotations

import html
from typing import Any, Dict, List, Sequence, Tuple

from .persona import Persona

e = html.escape


# ---------------------------------------------------------------------------
# Stylesheet
# ---------------------------------------------------------------------------

def css(p: Persona) -> bytes:
    r = p.r("css")
    hue = r.randint(0, 359)
    hue2 = (hue + r.choice((25, 40, 150, 180, 210))) % 360
    accent = f"hsl({hue} {r.randint(45, 85)}% {r.randint(32, 48)}%)"
    second = f"hsl({hue2} {r.randint(40, 80)}% {r.randint(35, 50)}%)"
    ink, mute = f"hsl({hue} {r.randint(8, 30)}% {r.randint(8, 18)}%)", f"hsl({hue} {r.randint(5, 18)}% {r.randint(38, 48)}%)"
    line, soft = f"hsl({hue} {r.randint(10, 30)}% {r.randint(86, 92)}%)", f"hsl({hue} {r.randint(20, 45)}% {r.randint(95, 98)}%)"
    radius = r.choice((0, 2, 3, 4, 6, 8, 10, 14))
    pad = r.randint(14, 30)
    font = r.choice(("system-ui, sans-serif", "Georgia, serif", "Verdana, sans-serif", "\"Segoe UI\", Arial, sans-serif",
                     "Inter, Arial, sans-serif", "\"Helvetica Neue\", Arial, sans-serif", "Tahoma, Geneva, sans-serif",
                     "\"Trebuchet MS\", sans-serif", "Cambria, Georgia, serif"))
    mono = r.choice(("monospace", "Consolas, monospace", "Menlo, monospace", "\"Courier New\", monospace"))

    def px(lo: int, hi: int) -> str:
        return f"{r.randint(lo, hi)}px"

    c = {k: "." + p.cls(k) for k in ("wrap", "nav", "logo", "links", "btn", "main", "hero", "lead", "grid", "card", "code",
                                     "small", "row", "err", "form", "tier", "ok", "foot", "band")}
    rules: List[Tuple[str, Dict[str, str]]] = [
        ("body", {"margin": "0", "font-family": font, "font-size": px(14, 18), "line-height": f"1.{r.randint(4, 75)}",
                  "color": ink, "background": r.choice(("#fff", "#fefefe", soft))}),
        ("a", {"color": accent, "text-decoration": r.choice(("none", "underline"))}),
        (c["wrap"], {"max-width": px(880, 1240), "margin": "0 auto", "padding": f"0 {pad}px"}),
        (c["nav"], {"border-bottom": f"{r.randint(1, 3)}px solid {line}", "padding": f"{px(10, 24)} 0"}),
        (c["nav"] + " " + c["wrap"], {"display": "flex", "gap": px(16, 34), "align-items": r.choice(("center", "baseline"))}),
        (c["logo"], {"font-weight": r.choice(("600", "700", "800")), "font-size": px(17, 24), "color": ink}),
        (c["links"], {"flex": "1", "display": "flex", "gap": px(12, 28)}),
        (c["btn"], {"display": "inline-block", "padding": f"{px(7, 13)} {px(14, 26)}", "border-radius": f"{radius}px",
                    "background": accent, "color": "#fff", "border": "0", "font-size": "1em"}),
        (c["hero"], {"padding": f"{px(40, 90)} 0", "background": r.choice((soft, f"linear-gradient({r.randint(90, 200)}deg, {soft}, #fff)"))}),
        ("h1", {"font-size": px(30, 52), "line-height": f"1.{r.randint(5, 30)}", "margin": f"0 0 {px(10, 22)}"}),
        ("h2", {"font-size": px(21, 32), "color": r.choice((ink, second))}),
        ("h3", {"font-size": px(16, 20), "margin": f"0 0 {px(4, 10)}"}),
        (c["lead"], {"color": mute, "font-size": px(17, 21), "max-width": px(460, 680)}),
        (c["main"], {"padding": f"{px(32, 70)} 0"}),
        (c["grid"], {"display": "grid", "gap": px(14, 30),
                     "grid-template-columns": f"repeat(auto-fit, minmax({px(210, 290)}, 1fr))"}),
        (c["card"], {"border": f"1px solid {line}", "border-radius": f"{radius}px", "padding": px(16, 30)}),
        (c["tier"], {"font-size": px(26, 38), "font-weight": "700", "color": second}),
        (c["code"], {"background": ink, "color": soft, "padding": px(12, 24), "border-radius": f"{radius}px",
                     "overflow-x": "auto", "font-family": mono, "font-size": px(12, 14)}),
        (c["small"], {"color": mute, "font-size": px(12, 14)}),
        (c["row"], {"display": "flex", "justify-content": "space-between", "padding": f"{px(8, 16)} 0",
                    "border-bottom": f"1px solid {line}"}),
        (c["ok"], {"color": f"hsl({r.randint(120, 165)} 60% 30%)", "font-weight": "600"}),
        (c["band"], {"border-top": f"1px solid {line}", "color": mute, "padding": f"{px(16, 34)} 0"}),
        (c["err"], {"color": f"hsl({r.randint(345, 365) % 360} 70% 42%)"}),
        (c["form"] + " input", {"display": "block", "width": "100%", "box-sizing": "border-box", "padding": px(8, 14),
                                "margin": f"{px(4, 8)} 0 {px(12, 20)}", "border": f"1px solid {line}",
                                "border-radius": f"{radius}px", "font-size": "1em"}),
        (c["form"], {"max-width": px(300, 440)}),
        (c["foot"], {"border-top": f"1px solid {line}", "color": mute, "padding": f"{px(20, 44)} 0", "font-size": px(12, 15)}),
    ]
    style = r.randint(0, 2)
    out = []
    for sel, decl in p.shuffle("cssorder", rules):
        items = p.shuffle("d" + sel, decl.items())
        if style == 0:
            out.append(sel + "{" + ";".join(f"{k}:{v}" for k, v in items) + "}")
        elif style == 1:
            out.append(sel + " {\n" + "".join(f"  {k}: {v};\n" for k, v in items) + "}\n")
        else:
            out.append(sel + " { " + " ".join(f"{k}: {v};" for k, v in items) + " }\n")
    return "".join(out).encode("ascii")


# ---------------------------------------------------------------------------
# Building blocks
# ---------------------------------------------------------------------------

# Block elements that mean the same to a browser; each install picks per role.
_BLOCKS = ("div", "section", "article", "main", "aside")


def _tag(p: Persona, name: str, role: str, inner: str, attrs: Sequence[Tuple[str, str]] = ()) -> str:
    if name in ("div", "section"):
        name = p.pick("tag:" + role, _BLOCKS)
    items = p.shuffle("at:" + role, [("class", p.cls(role))] + list(attrs)
                      + ([("id", p.word("id:" + role))] if name != "a" and role in ("nav", "foot", "hero") else []))
    return f"<{name}" + "".join(f" {k}=\"{e(v)}\"" for k, v in items) + f">{inner}</{name}>"


def _btn(p: Persona, href: str, label: str) -> str:
    return _tag(p, "a", "btn", e(label), [("href", href)])


def _cta(p: Persona, key: str) -> str:
    return p.say("cta" + key, "{Start|Begin|Try it|Sign up|Get started|Open an account|Create an account|Join}{| now| free| today}")


def _page(p: Persona, key: str, title: str, body: str) -> bytes:
    s = e(p.site)
    meta = p.shuffle("meta", [
        p.pick("m1", ["<meta charset=\"utf-8\">", "<meta charset=\"UTF-8\">", "<meta charset=utf-8>"]),
        "<meta name=\"viewport\" content=\"" + p.pick("m2", ["width=device-width, initial-scale=1", "width=device-width",
                                                         "width=device-width,initial-scale=1"]) + "\">",
        f"<link rel=\"stylesheet\" href=\"{e(p.css_path)}\">",
        "<title>" + p.pick("tt", ["{t} | {s}", "{t} - {s}", "{s}: {t}", "{s} | {t}", "{t} · {s}"]).replace(
            "{t}", e(title)).replace("{s}", s) + "</title>",
        p.pick("gen", ["", "", f"<meta name=\"theme-color\" content=\"#{p.r('tc').getrandbits(24):06x}\">",
                       f"<meta name=\"author\" content=\"{s}\">"]),
    ])
    nav = p.shuffle("nav", [
        ("/pricing", p.say("n1", "{Pricing|Plans|Prices|Cost}")), ("/docs", p.say("n2", "{Docs|Developers|API|Reference|Guides}")),
        ("/status", p.say("n3", "{Status|Uptime|Health|Service status}")), ("/", p.say("n4", "{Product|Overview|Home|Platform}"))])
    links = "".join(f"<a href=\"{u}\">{e(t)}</a>" for u, t in nav[:p.r("navn").randint(3, 4)])
    head = _tag(p, p.pick("navtag", ["header", "div", "nav"]), "nav", _tag(p, "div", "wrap", (
        _tag(p, "a", "logo", s, [("href", "/")]) + _tag(p, p.pick("lt", ["span", "div", "nav"]), "links", links)
        + _btn(p, "/login", p.say("n5", "{Sign in|Log in|Login|Account|Customers|Enter|Members}")))))
    legal = p.shuffle("legal", ["Privacy", "Terms", "Contact", "Careers", "About", "Blog", "Press", "Partners", "Cookies"])
    foot = _tag(p, p.pick("ft", ["footer", "div"]), "foot", _tag(p, "div", "wrap", (
        p.pick("copy", ["&copy; {y} {s}", "{s} {y}", "Copyright {y} {s}", "&copy; {s}"]).replace("{y}", str(p.year)).replace("{s}", s)
        + p.pick("co", ["", " Ltd", ", Inc.", " GmbH", " AB", " BV", " Pty", " LLC"]) + " "
        + p.pick("fs", [" / ", " | ", " ", " &middot; "]).join(f"<a href=\"/\">{x}</a>" for x in legal[:p.r("ln").randint(2, 5)]))))
    lang = p.pick("lang", ["en", "en-GB", "en-US"])
    doctype = p.pick("dt", ["<!doctype html>", "<!DOCTYPE html>"])
    nl = p.pick("nl", ["", "\n"])
    return nl.join([doctype + f"<html lang=\"{lang}\"><head>", *[m for m in meta if m], "</head><body>",
                    head, body, foot, "</body></html>"]).encode("utf-8")


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

def landing(p: Persona) -> bytes:
    t, rec, met = p.things, p.record, p.metric
    title = p.say("l0", "{" + t.capitalize() + "|" + rec.capitalize() + "s|Your " + t + "}{, sorted|, in order|, on time| made simple| without fuss| at a glance}")
    lead = p.say("l1", "{Keep|Track|Follow|See|Manage} {every|each} " + rec + " {in|from} one {place|screen|system|view}{.|, and|; }"
                 "{ see| watch| know} your " + met + " {before|long before|well before} {it slips|anyone asks|it hurts|the call comes}.")
    note = p.say("l2", "{No card|Nothing to install|Set up in a day|Cancel any time|Free for small teams}{.|!|}")
    hero = _tag(p, "section", "hero", _tag(p, "div", "wrap", "".join(p.shuffle("heroo", [
        "<h1>" + e(title) + "</h1>" + _tag(p, "p", "lead", e(lead)),
        "<p>" + _btn(p, "/login", _cta(p, "a")) + " " + _tag(p, "span", "small", e(note)) + "</p>"]))))
    cards = []
    for i, area in enumerate(p.areas[:p.pick("cards", [3, 4, 6])]):
        text = p.say(f"c{i}", "{" + "|".join([
            "{Fewer|No more} {spreadsheets|emails|phone calls} {about|for|over} " + area.lower(),
            area + " {that|which} {update|refresh|sync} {hourly|daily|by themselves|as you work}",
            "{One|A single} {list|board|queue} for {all|every bit of} " + area.lower(),
            "{Rules|Alerts|Reports} {you|your team|anyone} can {set|change|read} in {minutes|a minute|seconds}",
            "{Built|Made|Shaped} {with|by|for} people who {run|own|handle} " + area.lower(),
            "{Import|Bring|Load} " + area.lower() + " from {a file|any tool|email|the API}"]) + "}")
        cards.append(_tag(p, "div", "card", f"<h3>{e(area)}</h3><p>{e(text)}.</p>"))
    names = [p.name(f"cust{i}") + p.pick(f"cs{i}", ["", "", " Group", " & Co", " " + p.name(f"cu{i}")])
             for i in range(p.r("custn").randint(3, 6))]
    band = _tag(p, "section", "band", _tag(p, "div", "wrap", e(p.say("bw", "{Used by|Trusted by|Teams at|Customers:|In use at}"))
                                           + " " + p.pick("bs", [", ", " / ", " · "]).join(e(n) for n in names)))
    grid = _tag(p, "section", "main", _tag(p, "div", "wrap", "<h2>" + e(p.say("gh", "{What|All that|Everything} {it does|you get|is inside|we cover}"))
                                           + "</h2>" + _tag(p, "div", "grid", "".join(cards))))
    r = p.r("quote")
    stat = _tag(p, "section", "main", _tag(p, "div", "wrap", _tag(p, "p", "lead", e(
        p.say("q1", "{Customers|Teams|Users} {cut|improved|halved|bettered} " + met + " by ") + f"{r.randint(9, 61)}%"
        + p.say("q2", " {in|within|after} ") + f"{r.randint(2, 11)} " + p.say("q3", "{weeks|months}") + "."))))
    return _page(p, "landing", p.say("lt", "{Home|Welcome|Overview|" + t.capitalize() + " software|" + rec.capitalize() + " tracking}"),
                 hero + "".join(p.shuffle("sections", [band, grid, stat])))


def pricing(p: Persona) -> bytes:
    r = p.r("price")
    cur = r.choice(("$", "€", "£", "US$ "))
    base = r.choice((9, 12, 15, 19, 24, 29, 35, 39, 45, 49))
    names = r.choice((("Free", "Team", "Business"), ("Starter", "Growth", "Scale"), ("Basic", "Plus", "Premium"),
                      ("Solo", "Studio", "Company"), ("Bronze", "Silver", "Gold"), ("Small", "Medium", "Large")))
    costs = [cur + "0" if r.random() < 0.5 else f"{cur}{base}", f"{cur}{base * r.randint(3, 6)}",
             r.choice(("Custom", "On request", "Ask us", f"{cur}{base * r.randint(9, 18)}"))]
    cards = []
    for i, (name, cost) in enumerate(zip(names, costs)):
        feats = [f"{r.randint(2, 90) * 10 ** (i + 1):,} {p.things}", f"{r.randint(1, 12) * (i + 1)} "
                 + r.choice(("seats", "users", "logins", "people")), p.areas[i], p.areas[i + 2],
                 r.choice(("Email help", "Chat help", "Phone support", "Forum access", "Named contact"))]
        lis = "".join(f"<li>{e(f)}</li>" for f in p.shuffle(f"feat{i}", feats)[:r.randint(3, 5)])
        cards.append(_tag(p, "div", "card", f"<h3>{name}</h3>" + _tag(p, "div", "tier", e(cost)) + f"<ul>{lis}</ul>"
                          + _btn(p, "/login", _cta(p, str(i)))))
    lead = p.say("pl", "{Pay|You pay} {for|by} {what you use|seat|the month|volume}. {Change|Switch|Leave} {any time|when you like|monthly}.")
    h = p.say("ph", "{Plans|Pricing|Prices|What it costs|Pick a plan|Simple plans}{| for every team| that scale| and limits}")
    return _page(p, "pricing", p.say("n1", "{Pricing|Plans|Prices|Cost}"), _tag(p, "section", "main", _tag(p, "div", "wrap", (
        f"<h1>{e(h)}</h1>" + _tag(p, "p", "lead", e(lead)) + _tag(p, "div", "grid", "".join(cards))))))


def docs(p: Persona) -> bytes:
    from .pages import _operations
    sep = " " * p.r("dsep").randint(1, 6)
    lines = [f"{m.upper()}{sep}{path}" + (f"{sep}# {s}" if p.r("dc" + path).random() < 0.5 else "")
             for path, m, s, _ in p.shuffle("dops", _operations(p))]
    r = p.r("docs")
    auth = p.say("d1", "{Send|Pass|Put|Add} {your|the|a} {token|key} {in|as|with} {the|an} Authorization {header|field}{.|, please.| {on|with|for} {each|every} {call|request}.}")
    spec = p.say("d2", "{The|Our|A} {full|complete|current} {spec|schema|description} {is|lives|sits} {at|in|under}")
    limit = p.say("d3", "{Limit|Quota|Rate limit}: ") + f"{r.randint(2, 60) * 10} " + p.say("d4", "{calls|requests} {a|per} {minute|hour}")
    ttl = p.say("d5", "{Tokens|Keys|Sessions} {last|expire after|live for} ") + f"{r.choice((10, 15, 20, 30, 45, 60, 90))} " + p.say("d6", "{min|minutes}")
    paras = [f"<p>{e(auth)}</p>", f"<p>{e(spec)} " + p.pick("dl", ["<a href=\"/openapi.json\">{}</a>", "<a href='/openapi.json'>{}</a>", "<b><a href=\"/openapi.json\">{}</a></b>",
                                             "<code><a href=/openapi.json>{}</a></code>"]).format(p.say("dl2", "{openapi.json|this address|OpenAPI|JSON|here|this file}"))
             + p.pick("dl3", [".</p>", "</p>", " (JSON).</p>", " - JSON.</p>"]),
             f"<p>{e(limit)}. {e(ttl)}.</p>", _tag(p, "pre", "code", e("\n".join(lines)))]
    h = p.say("dh", "{API|Developer|REST API} {reference|guide|docs|manual|notes}")
    return _page(p, "docs", h, _tag(p, "section", "main", _tag(p, "div", "wrap", f"<h1>{e(h)}</h1>" + "".join(p.shuffle("dorder", paras)))))


def status(p: Persona) -> bytes:
    up = p.say("s1", "{Up|Operational|Online|OK|Normal|Running}")
    comps = p.shuffle("scomp", p.areas + ["API", "Web app", "Sign in", "Email"])[:p.r("sn").randint(4, 8)]
    rows = "".join(_tag(p, "div", "row", f"<span>{e(c)}</span>" + _tag(p, "span", "ok", up)) for c in comps)
    banner = p.say("s2", "{All|Every} {systems|services|parts} {are|look} {up|fine|well|healthy|normal}")
    pct = f"{99 + p.r('pct').randint(80, 99) / 100:.2f}%"
    tail = p.say("s3", "{Uptime|Availability} {this|last} {month|quarter|year}: ") + pct
    h = p.say("sh", "{Status|System status|Service health|Uptime|Is it up?}")
    return _page(p, "status", h, _tag(p, "section", "main", _tag(p, "div", "wrap", (
        f"<h1>{e(h)}</h1>" + "".join(p.shuffle("so", [_tag(p, "p", "ok", e(banner)), rows, _tag(p, "p", "small", e(tail))]))))))


def login(p: Persona, csrf: str, error: bool = False, notice: str = "") -> bytes:
    lo, hi = p.password_hint
    hint = p.say("lh", f"{{{lo} to {hi} characters|{lo}-{hi} characters|Between {lo} and {hi} characters|Length: {lo} to {hi}}}")
    err = _tag(p, "p", "err", e(p.say("le", "{Wrong|Incorrect|Invalid|Unknown} {username or password|login|details|credentials}{.|}"))) if error else ""
    note = _tag(p, "p", "err", e(notice)) if notice else ""
    uid, pid = p.word("uid", 1), p.word("pid")
    h = p.say("lt1", "{Sign in|Log in|Welcome back|Login|Account login}")

    def field(kind: str, name: str, fid: str, label: str, more: str) -> str:
        attrs = p.shuffle("in" + name, [f"type=\"{kind}\"", f"name=\"{name}\"", f"id=\"{fid}\"", "required", more])
        return f"<label for=\"{fid}\">{label}</label><input " + " ".join(a for a in attrs if a) + ">"

    form_attrs = p.shuffle("fa", ["method=\"post\"", "action=\"/login\"", f"class=\"{p.cls('form')}\""])
    return _page(p, "login", h, _tag(p, "section", "main", _tag(p, "div", "wrap", (
        f"<h1>{e(h)}</h1><form {' '.join(form_attrs)}>"
        f"<input type=\"hidden\" name=\"csrf\" value=\"{e(csrf)}\">"
        + field("text", "username", uid, e(p.say("lu", "{Username|User|User name|Login|Account}")), "maxlength=\"32\"")
        + field("password", "password", pid, e(p.say("lp", "{Password|Your password|Passphrase}")) + " "
                + _tag(p, "span", "small", f"({e(hint)})"), "")
        + f"<button {' '.join(p.shuffle('ba', ['type=' + chr(34) + 'submit' + chr(34), 'class=' + chr(34) + p.cls('btn') + chr(34)]))}>"
        + e(p.say("lb", "{Sign in|Log in|Continue|Go|Enter|Next}")) + f"</button>{err}{note}</form>"))))


def too_many(p: Persona) -> str:
    return p.say("tm", "{Too many|Several} {attempts|tries|failed logins}. {Try|Come back|Wait and try} {later|again later}.")

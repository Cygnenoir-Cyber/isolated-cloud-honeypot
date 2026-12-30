"""Every install must look different: compare pairs of installs."""

from __future__ import annotations

import itertools
import re

import pytest

from honeypot import pages, site_pages
from honeypot.persona import PROVIDER_RE, Persona

SEEDS = [f"seed{i:04d}" for i in range(24)]
MAX_SHARED = 40
MAX_INSTALLS = 5  # of 24
# Fragments any website may contain. Everything else is compared as served.
COMMON = [
    r"<meta name=\"viewport\" content=\"[^\"]*\">",
    r"<!doctype html>",
    r"<link rel=\"stylesheet\" href=\"",
    r"<\?xml version=\"1.0\" encoding=\"UTF-8\"\?>",
    r"<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">",
    r"\+refs/heads/\*:refs/remotes/origin/\*",
    r"repositoryformatversion = 0",
    r"\[remote \"origin\"\]",
    r"\[branch \"",
    r"\tremote = origin\n\tmerge = refs/heads/",
    r"logallrefupdates = true",
    r"<input type=\"hidden\" name=\"csrf\" value=\"[^\"]*\">",
    r"\"securitySchemes\": *\{",
    r"\"type\": *\"http\"",
    r"\"scheme\": *\"bearer\"",
    r"\"(responses|description|components)\":",
    # closing tags in a row, common CSS idioms, one-line sitemap and robots entries
    r"(</[a-z0-9]+>\s*){2,}",
    r"repeat\(auto-fit, minmax\(",
    r"justify-content: ?space-between",
    r"text-decoration: ?underline",
    r"border(-bottom)?: ?1px solid",
    r"\(/api/v[1-4]/admin/export\)",
    r"</loc><lastmod>[0-9-]*</lastmod>",
    r"<url><loc>[a-z/]*",
    r"<(changefreq|priority)>[a-z0-9.]*</",
    r"User-agent: \*",
    r"Disallow: /(admin|search|tmp/|\.env)\n",
    r"Sitemap: /sitemap.xml",
    r"<button type=\"submit\" class=\"",
    r"\"openapi\": *\"3[.0-9]*\"",
]


def documents(p):
    d = {"/": site_pages.landing(p), "/pricing": site_pages.pricing(p), "/docs": site_pages.docs(p),
         "/status": site_pages.status(p), "/login": site_pages.login(p, "C" * 43), "css": site_pages.css(p),
         "/robots.txt": pages.robots(p), "/sitemap.xml": pages.sitemap(p), "/llms.txt": pages.llms_txt(p),
         "/security.txt": pages.security_txt(p), "/openapi.json": pages.openapi(p), "/.env": pages.dotenv(p),
         "/.git/config": pages.git_config(p), "/config.json": pages.config_json(p), "users": pages.fake_users(p),
         "status": pages.status_json(p)}
    return {k: v.decode("utf-8") for k, v in d.items()}


def reduced(text):
    for rx in COMMON:
        text = re.sub(rx, "\x00", text, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", text)


def windows(text, n=MAX_SHARED):
    return {w for w in (text[i:i + n] for i in range(len(text) - n + 1)) if "\x00" not in w}


def test_same_seed_same_pages():
    assert documents(Persona(SEEDS[0])) == documents(Persona(SEEDS[0]))


def test_no_page_is_shared_and_no_long_string_is_common():
    """A scanner needs one string that finds most installs. Two installs may
    draw the same words by chance; no long run may turn up in many of them."""
    docs = {s: documents(Persona(s)) for s in SEEDS}
    grams = {s: {k: windows(reduced(v)) for k, v in d.items()} for s, d in docs.items()}
    for a, b in itertools.combinations(SEEDS, 2):
        for k in docs[a]:
            assert docs[a][k] != docs[b][k], (k, a, b)
    seen = {}
    for s in SEEDS:
        for w in set().union(*grams[s].values()):
            seen[w] = seen.get(w, 0) + 1
    common = sorted(((n, w) for w, n in seen.items() if n > MAX_INSTALLS), reverse=True)
    assert not common, common[:12]


def test_planted_secrets_have_no_common_shape():
    values = [v for s in SEEDS for v in Persona(s).secrets.values()]
    assert len(set(values)) == len(values)
    for v in values:
        assert not PROVIDER_RE.search(v) and "CANARY" not in v.upper() and len(v) not in (32, 40, 64)


def test_find_secret_in_every_written_form():
    import base64
    from urllib.parse import quote
    p = Persona(SEEDS[1])
    v = p.secrets["GIT"]
    for text in (v, "Bearer " + v, "x=" + "".join(f"%{ord(c):02x}" for c in v), quote(v),
                 "Basic " + base64.b64encode(("deploy:" + v).encode()).decode()):
        assert p.find_secret(["zz", text]) == "GIT"
    assert p.find_secret(["Bearer " + Persona(SEEDS[2]).secrets["GIT"], "", None]) is None


def test_documents_carry_their_secrets():
    p = Persona(SEEDS[3])
    d = documents(p)
    for lab in ("APPKEY", "DBPASS", "APITOKEN", "JWT"):
        assert p.secrets[lab] in d["/.env"]
    assert p.secrets["GIT"] in d["/.git/config"] and p.secrets["CONFIG"] in d["/config.json"]
    assert p.secrets["USERS"] in d["users"]


def test_robots_does_not_mention_the_console():
    for s in SEEDS:
        assert "console" not in documents(Persona(s))["/robots.txt"]


def test_pages_have_no_unresolved_markup():
    for s in SEEDS:
        for k, v in documents(Persona(s)).items():
            if k not in ("css", "/openapi.json", "/config.json", "users", "status", "/docs"):
                assert "{" not in v and "|}" not in v, (s, k)


@pytest.mark.parametrize("bad", ["", "short", "has space 1", "x" * 65])
def test_bad_seeds(bad):
    with pytest.raises(ValueError):
        Persona(bad)

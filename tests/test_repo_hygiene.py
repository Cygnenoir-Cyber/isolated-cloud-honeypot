"""Repository-wide rules: Python 3.9 syntax, no dashes in UI text, no secrets or IDs."""

from __future__ import annotations

import ast
import os
import re
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHES = {chr(0x2014), chr(0x2013)}  # em and en dash


def tracked_files():
    try:
        out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        files = [f for f in out.splitlines() if f]
    except (OSError, subprocess.CalledProcessError):
        files = []
        for d, dirs, names in os.walk(ROOT):
            dirs[:] = [x for x in dirs if x not in (".git", "build", "local-run", "__pycache__")]
            files += [os.path.relpath(os.path.join(d, n), ROOT) for n in names]
    return [f for f in files if not f.endswith((".whl", ".gz", ".db", ".pyc", ".png", ".webp", ".ico"))
            and os.path.exists(os.path.join(ROOT, f))]


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.parametrize("folder", ["honeypot", "scripts"])
def test_code_parses_as_python_39(folder):
    for name in sorted(os.listdir(os.path.join(ROOT, folder))):
        if name.endswith(".py"):
            ast.parse(read(os.path.join(folder, name)), filename=name, feature_version=(3, 9))


def test_no_shell_scripts_needed_on_the_operator_machine():
    # Only the instance (Amazon Linux) runs shell; deploy tooling is Python.
    shell = [f for f in tracked_files() if f.endswith(".sh")]
    assert shell == ["deploy/install.sh"], shell


def test_no_em_or_en_dashes_anywhere():
    for rel in tracked_files():
        text = read(rel)
        assert DASHES.isdisjoint(text), rel


def test_no_account_ids_keys_or_private_keys():
    allowed_ids = {"000000000000", "111111111111", "222222222222", "123456789012"}
    allowed_keys = {"AKIAIOSFODNN7EXAMPLE"}  # the AWS documentation example
    for rel in tracked_files():
        text = read(rel)
        for m in re.finditer(r"(?<![\w$.])\d{12}(?![\w.])", text):
            assert m.group(0) in allowed_ids, (rel, m.group(0))
        for m in re.finditer(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b", text):
            assert m.group(0) in allowed_keys, (rel, m.group(0))
        assert "-----BEGIN" not in text or rel.startswith("tests/"), rel
        assert "$argon2id$v=19$m=" not in text or rel.startswith(("tests/", "honeypot/auth.py")), rel


def test_planted_secrets_match_no_provider_format():
    from honeypot.persona import PROVIDER_RE, Persona
    for i in range(50):
        for value in Persona("seed%04d" % i).secrets.values():
            assert not PROVIDER_RE.search(value)
            assert not re.search(r"\b(AKIA|ASIA|sk-|ghp_|glpat-|xox[bp]-|AIza|eyJ)", value)


def test_ui_text_has_no_dashes():
    from honeypot import pages, site_pages
    from honeypot.persona import Persona
    blobs = []
    for i in range(20):
        p = Persona("seed%04d" % i)
        blobs += [site_pages.landing(p), site_pages.docs(p), site_pages.pricing(p), site_pages.status(p),
                  site_pages.login(p, "x" * 43, True, "n"), site_pages.css(p), pages.llms_txt(p), pages.robots(p)]
    for b in blobs:
        assert DASHES.isdisjoint(b.decode("utf-8")), b[:40]

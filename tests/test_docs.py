"""The documentation site: nav, workflow pinning, required statements."""

from __future__ import annotations

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def test_mkdocs_nav_files_exist():
    nav = read("mkdocs.yml").split("\nnav:\n", 1)[1]
    files = re.findall(r"^\s*-\s+[^:\n]+:\s*(\S+\.md)\s*$", nav, re.MULTILINE)
    assert len(files) >= 12
    for name in files:
        assert os.path.isfile(os.path.join(ROOT, "docs", name)), name


def test_workflow_actions_pinned_by_sha():
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", read(".github/workflows/docs.yml"), re.MULTILINE)
    assert len(uses) >= 5
    for ref in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref


def test_docs_requirements_are_pinned():
    for line in read("requirements-docs.txt").split():
        assert re.fullmatch(r"[\w.-]+==\d+(\.\d+)+", line), line


def test_docs_mention_costs_and_attribution():
    costs = read("docs/costs.md").lower()
    assert "always-free" in costs and "lambda" in costs
    assert "IP geolocation by DB-IP" in read("docs/lookups.md")
    assert "db-ip.com" in read("docs/lookups.md")


def test_readers_are_told_about_reporting_and_real_costs():
    for rel in ("README.md", "docs/reporting.md"):
        text = " ".join(read(rel).replace(">", " ").split()).lower()
        assert "reporting is off" in text and "require" in text, rel
    costs = read("docs/costs.md")
    assert "8.47" in costs and "t4g.micro" in costs and "750 hours" not in costs
    assert "free tier" not in read("README.md").split("## Costs")[0]

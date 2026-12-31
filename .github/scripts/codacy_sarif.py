"""Split Codacy's results into one SARIF file per analyser, without the noise.

    python .github/scripts/codacy_sarif.py results.sarif codacy-sarif

Codacy writes one SARIF run per analyser (about 28) into a single file. Code
scanning rejects several runs with the same category, and more than 20 runs
in one upload. So each analyser gets its own file and category
(codacy/<analyser>), in batches of at most 20 files.

Without a project token Codacy runs every analyser with its default rules.
Two lists below leave out what this project does not act on, each entry with
its reason. Nothing from a security analyser is left out except for made-up
values under tests/. The log shows how many results each analyser lost.
"""

import json
import os
import re
import sys

BATCH, BATCHES = 20, 3

# Analysers that repeat another one. Their runs are uploaded empty, which
# closes the alerts opened under them before.
REPEATS = {
    "Pylint": "the old Pylint; Pylintpython3 is the current one and reports the same code",
    "Prospector": "runs Pylint, Pyflakes and others again; Pylintpython3, Ruff and Bandit cover the same ground",
    "Csslint": "no longer maintained and does not know current CSS; Stylelint covers the file",
}

# (analyser, message, path prefix, reason)
NOT_ENFORCED = [
    ("Pylintpython3", r"Missing (function or method|class|module) docstring", "",
     "names and tests explain most functions; docstrings are written where they add something"),
    ("Pylintpython3", r"Line too long", "", "Ruff checks this with the project's limit of 120, see ruff.toml"),
    ("Pylintpython3", r"Similar lines in \d+ files|Cyclic import", "", "about the shape of the code, not defects"),
    ("Pylintpython3", r"doesn't conform to \w+ naming style", "", "short names, and names set by the AWS API"),
    ("Pylintpython3", r"Too (many|few) ", "", "size counts, not defects"),
    ("Pylintpython3", r"Import outside toplevel", "", "imports kept local on purpose, for start-up time and cycles"),
    ("Pylintpython3", r"Import .* should be placed at the top of the module", "", "scripts set sys.path first"),
    ("Pylintpython3", r"Catching too general exception Exception", "",
     "the honeypot has to keep answering whatever a request does; each case is logged or commented"),
    ("Pylintpython3", r"Attribute '\w+' defined outside __init__", "", "http.server handlers have no useful __init__"),
    ("Pylintpython3", r"Unused argument", "", "signatures set by AWS, http.server, or a shared interface"),
    ("Pylintpython3", r"Formatting a regular string which could be an f-string", "", "Ruff decides, see ruff.toml"),
    ("Pylintpython3", r"Using the global statement|Lambda expression assigned to a variable", "",
     "deliberate and local"),
    ("Pylintpython3", r"Redefining name '\w+' from outer scope|Unused \w+ imported from tests\.", "tests/",
     "this is how pytest fixtures work"),
    ("Pylintpython3", r"Access to a protected member|can be simplified to|Use of exec", "tests/",
     "tests look inside on purpose, and compare with an exact value"),
    ("Ruff", r"datetime\.UTC|Replace aliased errors with", "", "needs Python 3.11 or 3.10; instances run 3.9"),
    ("Ruff", r"[Uu]nused `?noqa", "", "Codacy's rule set differs from ruff.toml, which needs these comments"),
    ("Markdownlint", r"Expected: 80; Actual: \d+", "", "line length of prose"),
    ("Markdownlint", r"First line in a file should be a top-level heading", ".github/", "a form, not a document"),
    ("Remark-lint", r"no-undefined-references", ".github/",
     "it reads the `[ ]` of a task list as a link; Markdownlint checks real references"),
    ("Remark-lint", r"no-undefined-references", "docs/superpowers/", "the same, in the plans' task lists"),
    ("Stylelint", r"to come before selector|to be kebab-case", "",
     "unrelated rules; class names come from stored values"),
    ("Biome", r"[Rr]edundant use strict", "", "the script is loaded as a classic script, not as a module"),
    ("Bandit", (r"hardcoded password|MD5|subprocess (call|module)|partial executable path|xml\.etree|exec detected"
                r"|binding to all interfaces|yaml load|assert detected|ssl context"), "tests/",
     "made-up values and local helpers of the test suite, never deployed"),
    ("Opengrep", r"MD5|subprocess function|SSL context", "tests/", "local helpers of the test suite, never deployed"),
]


def tool_name(run):
    name = run.get("tool", {}).get("driver", {}).get("name") or "tool"
    return re.sub(r" \(reported by Codacy\)$", "", name)


def left_out(tool, result):
    text = result.get("message", {}).get("text") or ""
    locations = result.get("locations") or [{}]
    path = locations[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri") or ""
    return any(tool == t and path.startswith(prefix) and re.search(message, text)
               for t, message, prefix, _ in NOT_ENFORCED)


def clean(run):
    """The run without the results this project does not act on, and how many those were."""
    tool, results = tool_name(run), run.get("results") or []
    keep = [] if tool in REPEATS else [r for r in results if not left_out(tool, r)]
    return dict(run, results=keep), len(results) - len(keep)


def main(argv):
    src, dest = argv
    with open(src, encoding="utf-8") as fh:
        sarif = json.load(fh)
    files, seen = [], {}
    for run in sarif.get("runs", []):
        name = run.get("tool", {}).get("driver", {}).get("name") or "tool"
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "tool"
        seen[slug] = seen.get(slug, 0) + 1
        if seen[slug] > 1:
            slug = f"{slug}-{seen[slug]}"
        run, dropped = clean(run)
        run["automationDetails"] = {"id": f"codacy/{slug}/"}
        files.append((slug, dict(sarif, runs=[run])))
        print(f"codacy/{slug}: {len(run['results'])} results, {dropped} left out")
    if len(files) > BATCH * BATCHES:
        sys.exit(f"{len(files)} analysers; add another upload step to the workflow")
    for i, (slug, doc) in enumerate(sorted(files, key=lambda f: f[0])):
        folder = os.path.join(dest, f"batch-{i // BATCH + 1}")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, slug + ".sarif"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)


if __name__ == "__main__":
    main(sys.argv[1:])

"""The Codacy workflow's filter: what it drops, and above all what it keeps."""

import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, ".github", "scripts", "codacy_sarif.py")


@pytest.fixture(scope="module")
def cs():
    spec = importlib.util.spec_from_file_location("codacy_sarif", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def result(text, path="honeypot/server.py"):
    return {"message": {"text": text}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}}}]}


def run(tool, *results):
    return {"tool": {"driver": {"name": tool + " (reported by Codacy)"}}, "results": list(results)}


def kept(cs, tool, *results):
    out, _ = cs.clean(run(tool, *results))
    return [r["message"]["text"] for r in out["results"]]


@pytest.mark.parametrize("path", ["honeypot/s3.py", "lambdas/report.py", "scripts/deploy.py", "deploy/template.yaml"])
@pytest.mark.parametrize("tool", ["Bandit", "Opengrep", "Checkov", "Trivy", "Shellcheck", "A tool added next year"])
def test_security_tools_are_never_filtered_outside_tests(cs, tool, path):
    for text in ("Possible hardcoded password: 'x'", "Missing function or method docstring", "Line too long (130/100)"):
        assert kept(cs, tool, result(text, path)) == [text]


def test_test_values_are_dropped_only_under_tests(cs):
    text = "Possible hardcoded password: 'hunter2'"
    assert kept(cs, "Bandit", result(text, "tests/test_auth.py")) == []
    for path in ("honeypot/auth.py", "scripts/tests/x.py", "honeypot/tests.py", ""):
        assert kept(cs, "Bandit", result(text, path)) == [text]
    other = "Starting a process with a shell, possible injection detected, security issue."
    assert kept(cs, "Bandit", result(other, "tests/test_auth.py")) == [other]


def test_repeats_of_other_analysers_are_emptied_but_still_uploaded(cs):
    # an empty run is what closes the alerts already open under that analyser
    for tool in ("Pylint", "Prospector", "Csslint"):
        out, dropped = cs.clean(run(tool, result("Unused import os")))
        assert out["results"] == [] and dropped == 1
    assert kept(cs, "Pylintpython3", result("Unused import os")) == ["Unused import os"]


def test_task_lists_are_not_undefined_links(cs):
    text = "[no-undefined-references] Found reference to undefined definition"
    for path in (".github/pull_request_template.md", "docs/superpowers/plans/x.md"):
        assert kept(cs, "Remark-lint", result(text, path)) == []
    for path in ("README.md", "docs/deploy.md"):
        assert kept(cs, "Remark-lint", result(text, path)) == [text]


def test_real_pylint_and_ruff_findings_stay(cs):
    real = ["Undefined variable 'x'", "Unused variable 'key'", "Dangerous default value [] as argument",
            "Consider explicitly re-raising using 'raise X from exc'",
            "Using open without explicitly specifying an encoding"]
    assert kept(cs, "Pylintpython3", *map(result, real)) == real
    style = ["Missing function or method docstring", "Line too long (118/100)", "Too many local variables (17/15)"]
    assert kept(cs, "Pylintpython3", *map(result, style)) == []
    assert kept(cs, "Ruff", result("Use `datetime.UTC` alias (UP017)"), result("`os` imported but unused (F401)")) == [
        "`os` imported but unused (F401)"]


def test_every_rule_has_a_reason_and_no_security_tool_has_a_code_rule(cs):
    assert all(len(why) > 15 for why in cs.REPEATS.values())
    for tool, _, path, why in cs.NOT_ENFORCED:
        assert len(why) > 15
        if tool in ("Bandit", "Opengrep"):
            assert path == "tests/"


def test_split_writes_every_analyser_in_batches(cs, tmp_path):
    src = tmp_path / "results.sarif"
    runs = [run(f"Tool{i:02d}", result("x")) for i in range(28)] + [run("Pylint", result("x"))]
    src.write_text(json.dumps({"version": "2.1.0", "runs": runs}), encoding="utf-8")
    cs.main([str(src), str(tmp_path / "out")])
    files = sorted(p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*.sarif"))
    assert len(files) == 29 and len([f for f in files if f.startswith("batch-1/")]) == 20
    doc = json.loads((tmp_path / "out" / next(f for f in files if "pylint" in f)).read_text(encoding="utf-8"))
    assert doc["runs"][0]["results"] == []
    # categories must keep their names, or the old alerts would never close
    assert doc["runs"][0]["automationDetails"]["id"] == "codacy/pylint-reported-by-codacy/"
    with pytest.raises(SystemExit):
        src.write_text(json.dumps({"runs": [run(f"T{i}") for i in range(61)]}), encoding="utf-8")
        cs.main([str(src), str(tmp_path / "out2")])

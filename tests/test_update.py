from __future__ import annotations

import os

from scripts import update

CHANGELOG = "# Changelog\n\n## 1.1.0\n\n- new thing\n\n## 1.0.0\n\n- first\n"


class Git:
    def __init__(self, root, inside="true", dirty="", fail=None, detached=False):
        self.calls, self.root, self.inside, self.dirty, self.fail = [], root, inside, dirty, fail
        self.detached = detached

    def __call__(self, args, cwd):
        self.calls.append(list(args))
        a = list(args)
        if a[:2] == ["rev-parse", "--is-inside-work-tree"]:
            return (0, self.inside + "\n") if self.inside else (128, "fatal")
        if a[0] == "status":
            return 0, self.dirty
        if a[0] == "symbolic-ref" and a[1] == "-q":
            return (1, "") if self.detached else (0, "refs/heads/main\n")
        if a[0] == "symbolic-ref":
            return 0, "origin/main\n"
        if a[0] == "rev-parse":
            return 0, "abc123\n"
        if self.fail and a[0] == self.fail:
            return 1, "boom"
        if a[0] in ("merge", "checkout", "switch"):
            with open(os.path.join(self.root, "honeypot", "__init__.py"), "w", encoding="utf-8") as fh:
                fh.write('__version__ = "1.1.0"\n')
        return 0, ""


def make_root(tmp_path):
    (tmp_path / "honeypot").mkdir()
    (tmp_path / "honeypot" / "__init__.py").write_text('__version__ = "1.0.0"\n')
    (tmp_path / "CHANGELOG.md").write_text(CHANGELOG)
    return str(tmp_path)


def test_update_refuses_dirty_tree(tmp_path, capsys):
    root = make_root(tmp_path)
    git = Git(root, dirty=" M scripts/deploy.py\n")
    deployed = []
    rc = update.main(["--stack", "s", "--region", "r", "--yes"], runner=git,
                     deploy_main=lambda a: deployed.append(a) or 0, root=root)
    assert rc == 1 and not deployed
    assert "uncommitted" in capsys.readouterr().err
    assert not any(c[0] in ("fetch", "merge", "checkout") for c in git.calls)


def test_update_fast_forward_then_deploy_same_args(tmp_path, capsys):
    root = make_root(tmp_path)
    git = Git(root)
    deployed = []
    rc = update.main(["--stack", "hp", "--region", "eu-north-1", "--profile", "p", "--yes",
                      "--site-name", "Acme", "--no-geo"], runner=git,
                     deploy_main=lambda a: deployed.append(a) or 0, root=root)
    assert rc == 0
    assert ["fetch", "--tags", "--quiet"] in git.calls
    assert ["merge", "--ff-only", "@{u}"] in git.calls
    assert deployed == [["--stack", "hp", "--region", "eu-north-1", "--profile", "p",
                         "--site-name", "Acme", "--no-geo"]]
    out = capsys.readouterr().out
    assert "1.0.0" in out and "1.1.0" in out and "new thing" in out and "first" not in out


def test_update_ref_checks_out_tag(tmp_path):
    root = make_root(tmp_path)
    git = Git(root)
    deployed = []
    rc = update.main(["--stack", "s", "--region", "r", "--ref", "v1.1.0", "--yes"], runner=git,
                     deploy_main=lambda a: deployed.append(a) or 0, root=root)
    assert rc == 0 and ["checkout", "v1.1.0"] in git.calls
    assert not any(c[0] == "merge" for c in git.calls)
    assert deployed == [["--stack", "s", "--region", "r"]]


def test_update_not_a_checkout(tmp_path, capsys):
    root = make_root(tmp_path)
    git = Git(root, inside="")
    rc = update.main(["--stack", "s", "--region", "r", "--yes"], runner=git,
                     deploy_main=lambda a: 0, root=root)
    assert rc == 1
    assert "git clone https://github.com/Cygnenoir-Cyber/isolated-cloud-honeypot.git" in capsys.readouterr().out


def test_update_fetch_failure_and_prompt_decline(tmp_path):
    root = make_root(tmp_path)
    assert update.main(["--stack", "s", "--region", "r", "--yes"], runner=Git(root, fail="fetch"),
                       deploy_main=lambda a: 0, root=root) == 1
    deployed = []
    rc = update.main(["--stack", "s", "--region", "r"], runner=Git(root),
                     deploy_main=lambda a: deployed.append(a) or 0, root=root, ask=lambda p: "n")
    assert rc == 1 and not deployed


def test_update_status_ignores_untracked(tmp_path):
    git = Git(make_root(tmp_path))
    update.main(["--stack", "s", "--region", "r", "--yes"], runner=git,
                deploy_main=lambda a: 0, root=str(tmp_path))
    assert ["status", "--porcelain", "--untracked-files=no"] in git.calls


def test_update_after_ref_switches_back_to_main(tmp_path):
    root = make_root(tmp_path)
    git = Git(root, detached=True)
    rc = update.main(["--stack", "s", "--region", "r", "--yes"], runner=git,
                     deploy_main=lambda a: 0, root=root)
    assert rc == 0
    assert git.calls.index(["switch", "main"]) < git.calls.index(["merge", "--ff-only", "@{u}"])

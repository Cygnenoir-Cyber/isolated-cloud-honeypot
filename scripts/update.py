#!/usr/bin/env python3
"""Update a deployed honeypot to the latest source, keeping captured history.

    python scripts/update.py --stack honeypot --region eu-north-1 [--profile NAME] [--ref TAG] [--yes]
                             [deploy.py options]

Fetches the latest source with git, shows what changed, then runs
scripts/deploy.py with the same arguments. The new instance reloads captured
history from the bucket, so nothing is lost. Every deploy.py option is passed
through unchanged. Works on Windows, macOS and Linux.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import subprocess  # nosec B404 - fixed commands, no shell
import sys
from collections.abc import Sequence
from typing import Callable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLONE_URL = "https://github.com/Cygnenoir-Cyber/isolated-cloud-honeypot.git"

# runner(args, cwd) -> (returncode, stdout)
Runner = Callable[[Sequence[str], str], tuple[int, str]]


def run_git(args: Sequence[str], cwd: str) -> tuple[int, str]:
    try:
        p = subprocess.run(["git", *args], cwd=cwd, stdout=subprocess.PIPE,  # nosec B603, B607
                           stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", check=False)
    except OSError:
        return 127, ""
    return p.returncode, p.stdout


def read_version(root: str) -> str:
    try:
        with open(os.path.join(root, "honeypot", "__init__.py"), encoding="utf-8") as fh:
            m = re.search(r'__version__\s*=\s*"([^"]+)"', fh.read())
    except OSError:
        return "unknown"
    return m.group(1) if m else "unknown"


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def changelog_between(text: str, old: str, new: str) -> str:
    """Sections whose version is newer than old and at most new."""
    parts = re.split(r"(?m)^(?=## )", text)
    out = []
    for part in parts:
        m = re.match(r"## \[?(\d+(?:\.\d+)*)", part)
        if not m:
            continue
        try:
            if _vkey(old) < _vkey(m.group(1)) <= _vkey(new):
                out.append(part.rstrip())
        except ValueError:
            continue
    return "\n\n".join(out)


def load_deploy_main(root: str) -> Callable[[list[str]], int]:
    """Load scripts/deploy.py fresh from disk (it may have just changed)."""
    scripts = os.path.join(root, "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    for name in [n for n in sys.modules if n in ("_aws", "geo_db", "build_lambda", "build_bundle", "clean_captures",
                                                 "make_credential", "deploy_script")]:
        del sys.modules[name]
    spec = importlib.util.spec_from_file_location("deploy_script", os.path.join(scripts, "deploy.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["deploy_script"] = mod
    spec.loader.exec_module(mod)
    return mod.main


def fail(msg: str) -> int:
    print("error: " + msg, file=sys.stderr)
    return 1


def main(argv: list[str] | None = None, runner: Runner | None = None,
         deploy_main: Callable[[list[str]], int] | None = None, root: str = ROOT,
         ask: Callable[[str], str] = input) -> int:
    ap = argparse.ArgumentParser(description="Update a deployed honeypot to the latest source.",
                                 epilog="Any other option is passed to scripts/deploy.py unchanged.")
    ap.add_argument("--stack", required=True, help="CloudFormation stack name")
    ap.add_argument("--region", required=True, help="region of the stack")
    ap.add_argument("--profile", help="AWS CLI profile")
    ap.add_argument("--ref", metavar="TAG", help="check out this tag instead of fast-forwarding")
    ap.add_argument("--yes", action="store_true", help="do not ask before deploying")
    args, extra = ap.parse_known_args(argv)
    git = runner or run_git

    rc, out = git(["rev-parse", "--is-inside-work-tree"], root)
    if rc != 0 or out.strip() != "true":
        print("This folder is not a git checkout, so it cannot be updated in place.")
        print("Get the project with git, then run this script from the clone:")
        print("  git clone " + CLONE_URL)
        return 1
    rc, out = git(["status", "--porcelain", "--untracked-files=no"], root)
    if rc != 0:
        return fail("git status failed: " + out.strip())
    if out.strip():
        return fail("the working tree has uncommitted changes; commit or stash them first:\n" + out.rstrip())

    old_version = read_version(root)
    old_sha = git(["rev-parse", "HEAD"], root)[1].strip()
    rc, out = git(["fetch", "--tags", "--quiet"], root)
    if rc != 0:
        return fail("git fetch failed: " + out.strip())
    if args.ref:
        rc, out = git(["checkout", args.ref], root)
    else:
        if git(["symbolic-ref", "-q", "HEAD"], root)[0] != 0:
            # Detached (an earlier --ref): go back to the main branch first.
            rc, out = git(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"], root)
            branch = out.strip().split("/", 1)[-1] if rc == 0 and out.strip() else "main"
            rc, out = git(["switch", branch], root)
            if rc != 0:
                return fail(f"HEAD is detached and could not switch to {branch}; "
                            f"run git switch {branch} or pass --ref: " + out.strip())
        rc, out = git(["merge", "--ff-only", "@{u}"], root)
    if rc != 0:
        return fail("could not move to the new source: " + out.strip())

    new_version = read_version(root)
    new_sha = git(["rev-parse", "HEAD"], root)[1].strip()
    print(f"Version before: {old_version}")
    print(f"Version after:  {new_version}")
    notes = ""
    try:
        with open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8") as fh:
            notes = changelog_between(fh.read(), old_version, new_version)
    except OSError:
        pass
    if notes:
        print("\nChanges:\n" + notes + "\n")
    elif old_sha and new_sha and old_sha != new_sha:
        print("\nChanges:\n" + git(["log", "--oneline", f"{old_sha}..{new_sha}"], root)[1].rstrip() + "\n")
    else:
        print("Already up to date.")

    if not args.yes and ask("Deploy this version now? [y/N] ").strip().lower() not in ("y", "yes"):
        print("Stopped before deploying.")
        return 1

    dargs = ["--stack", args.stack, "--region", args.region]
    if args.profile:
        dargs += ["--profile", args.profile]
    dargs += extra
    fn = deploy_main or load_deploy_main(root)
    return int(fn(dargs) or 0)


if __name__ == "__main__":
    sys.exit(main())

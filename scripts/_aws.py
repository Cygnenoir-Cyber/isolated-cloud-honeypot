"""Thin wrapper around the AWS CLI shared by deploy.py and destroy.py.

Runs `aws` with a fixed --region and optional --profile, without a shell, so
the same code works in PowerShell, cmd, bash and zsh. When --profile is not
given the CLI falls back to AWS_PROFILE and then the default profile.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Callable, List, Optional, Sequence, Tuple

STACK_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,99}$")
REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-[0-9]$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9_.+=,@-]{1,128}$")

# runner(argv, capture) -> (returncode, stdout, stderr). With capture=False
# output goes straight to the terminal and stdout/stderr come back empty.
Runner = Callable[[List[str], bool], Tuple[int, str, str]]


class AwsError(Exception):
    pass


def subprocess_runner(argv: List[str], capture: bool) -> Tuple[int, str, str]:
    exe = shutil.which(argv[0])
    if not exe:
        raise AwsError("the AWS CLI v2 is required (https://aws.amazon.com/cli/) and must be on PATH")
    env = dict(os.environ, AWS_PAGER="")
    if capture:
        p = subprocess.run([exe] + argv[1:], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, env=env)
        return p.returncode, p.stdout, p.stderr
    p = subprocess.run([exe] + argv[1:], env=env)
    return p.returncode, "", ""


class Aws:
    def __init__(self, region: str, profile: Optional[str] = None, runner: Optional[Runner] = None):
        if not REGION_RE.match(region or ""):
            raise AwsError(f"bad region {region!r}")
        if profile is not None and not PROFILE_RE.match(profile):
            raise AwsError(f"bad profile name {profile!r}")
        self.region = region
        self.profile = profile
        self.base = ["aws", "--region", region]
        if profile:
            self.base += ["--profile", profile]
        self.runner = runner or subprocess_runner

    def check_cli_v2(self) -> None:
        """Refuse AWS CLI v1: it lacks `sso login` and differs in output."""
        rc, out, err = self.runner(["aws", "--version"], True)
        text = (out + " " + err).strip()  # v1 may print the version on stderr
        m = re.search(r"aws-cli/(\d+)\.", text)
        if rc != 0 or not m:
            raise AwsError("could not run `aws --version`; install the AWS CLI v2")
        if int(m.group(1)) < 2:
            found = text.split()[0]
            raise AwsError(
                f"the AWS CLI v2 is required, but `aws` is {found}. Uninstall v1, install v2 "
                "(https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), "
                "open a new terminal and check `aws --version`.")

    def _run(self, args: Sequence[str], capture: bool) -> Tuple[int, str, str]:
        return self.runner(self.base + list(args), capture)

    def ok(self, *args: str) -> bool:
        """True when the call succeeds; output is discarded."""
        rc, _, _ = self._run(args, True)
        return rc == 0

    def text(self, *args: str) -> str:
        """Run a call with --output text and return its trimmed output ('' for None)."""
        rc, out, err = self._run(list(args) + ["--output", "text"], True)
        if rc != 0:
            raise AwsError(f"aws {' '.join(args[:2])} failed: {err.strip() or 'exit ' + str(rc)}")
        value = out.strip()
        return "" if value == "None" else value

    def stream(self, *args: str) -> None:
        """Run a call with its output on the terminal; raise on failure."""
        rc, _, _ = self._run(args, False)
        if rc != 0:
            raise AwsError(f"aws {' '.join(args[:2])} failed (exit {rc})")

    # Stack helpers.

    def stack_exists(self, stack: str) -> bool:
        return self.ok("cloudformation", "describe-stacks", "--stack-name", stack)

    def stack_output(self, stack: str, key: str) -> str:
        return self.text("cloudformation", "describe-stacks", "--stack-name", stack,
                         "--query", f"Stacks[0].Outputs[?OutputKey=='{key}'].OutputValue")

    def stack_param(self, stack: str, key: str) -> str:
        return self.text("cloudformation", "describe-stacks", "--stack-name", stack,
                         "--query", f"Stacks[0].Parameters[?ParameterKey=='{key}'].ParameterValue")


def check_stack_name(stack: str) -> None:
    if not STACK_RE.match(stack or ""):
        raise AwsError(f"bad stack name {stack!r}")

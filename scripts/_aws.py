"""Thin wrapper around the AWS CLI shared by deploy.py and destroy.py.

Runs `aws` with a fixed --region and optional --profile, without a shell, so
the same code works in PowerShell, cmd, bash and zsh. When --profile is not
given the CLI falls back to AWS_PROFILE and then the default profile.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404 - fixed commands, no shell
from collections.abc import Sequence
from typing import Callable

STACK_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,99}$")
REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-[0-9]$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9_.+=,@-]{1,128}$")

# runner(argv, mode) -> (returncode, stdout, stderr). Modes:
#   "capture"   stdout and stderr captured
#   "stdout"    stdout captured; stdin and stderr stay on the terminal, so the
#               CLI can ask for an MFA code
#   "terminal"  everything on the terminal; stdout and stderr come back empty
CAPTURE, STDOUT, TERMINAL = "capture", "stdout", "terminal"
Runner = Callable[[list[str], str], tuple[int, str, str]]


class AwsError(Exception):
    pass


def subprocess_runner(argv: list[str], mode: str) -> tuple[int, str, str]:
    exe = shutil.which(argv[0])
    if not exe:
        raise AwsError("the AWS CLI v2 is required (https://aws.amazon.com/cli/) and must be on PATH")
    env = dict(os.environ, AWS_PAGER="")
    if mode == CAPTURE:
        p = subprocess.run([exe, *argv[1:]], capture_output=True, text=True, env=env, check=False)  # nosec B603 - fixed command, no shell
        return p.returncode, p.stdout, p.stderr
    if mode == STDOUT:
        p = subprocess.run([exe, *argv[1:]], stdout=subprocess.PIPE, text=True, env=env, check=False)  # nosec B603 - fixed command, no shell
        return p.returncode, p.stdout, ""
    p = subprocess.run([exe, *argv[1:]], env=env, check=False)  # nosec B603 - fixed command, no shell
    return p.returncode, "", ""


class Aws:
    def __init__(self, region: str, profile: str | None = None, runner: Runner | None = None):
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
        rc, out, err = self.runner(["aws", "--version"], CAPTURE)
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

    def _run(self, args: Sequence[str], mode: str) -> tuple[int, str, str]:
        return self.runner(self.base + list(args), mode)

    def account(self) -> str:
        """Who am I. Make this the first call that needs credentials.

        Its stdin and stderr stay on the terminal: an assume-role profile with
        mfa_serial asks for the MFA code here, and an expired or missing
        credential explains itself. The CLI then caches the role credentials
        (~/.aws/cli/cache) so the calls that follow do not ask again.
        """
        rc, out, _ = self._run(["sts", "get-caller-identity", "--query", "Account",
                                "--output", "text"], STDOUT)
        account = out.strip()
        if rc != 0 or not account.isdigit():
            raise AwsError("could not get credentials for "
                           + (f"profile {self.profile}" if self.profile else "the default profile")
                           + " (see the AWS CLI message above)")
        return account

    def ok(self, *args: str) -> bool:
        """True when the call succeeds; output is discarded."""
        rc, _, _ = self._run(args, CAPTURE)
        return rc == 0

    def text(self, *args: str) -> str:
        """Run a call with --output text and return its trimmed output ('' for None)."""
        rc, out, err = self._run([*list(args), "--output", "text"], CAPTURE)
        if rc != 0:
            raise AwsError(f"aws {' '.join(args[:2])} failed: {err.strip() or 'exit ' + str(rc)}")
        value = out.strip()
        return "" if value == "None" else value

    def stream(self, *args: str) -> None:
        """Run a call with its output on the terminal; raise on failure."""
        rc, _, _ = self._run(args, TERMINAL)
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

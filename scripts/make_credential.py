#!/usr/bin/env python3
"""Generate the operator credential on YOUR machine.

Writes {"username": ..., "hash": "$argon2id$..."} to --out (mode 0600) and
shows the 120 character password once: on the terminal, or in --password-file
(created 0600, refused if it exists). It is printed only when stderr is an
interactive terminal, so it never lands in a redirected log or CI output. The
password is never written anywhere else. Needs argon2-cffi: pip install argon2-cffi
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import string
import sys

from argon2 import PasswordHasher, Type

PASSWORD_LENGTH = 120
# Printable ASCII without quotes, backslash, backtick, dollar and space, so
# it pastes cleanly anywhere. About 6.3 bits per character.
ALPHABET = string.ascii_letters + string.digits + "!#%&()*+,-./:;<=>?@[]^_{|}~"
HASH_MEMORY_KIB = 65536
HASH_TIME_COST = 3
HASH_PARALLELISM = 1


def generate_password(length: int = PASSWORD_LENGTH) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def generate_username() -> str:
    return "op-" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(10))


def hash_password(password: str) -> str:
    ph = PasswordHasher(time_cost=HASH_TIME_COST, memory_cost=HASH_MEMORY_KIB,
                        parallelism=HASH_PARALLELISM, hash_len=32, salt_len=16, type=Type.ID)
    return ph.hash(password)


def _write_private(path: str, data: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)


def _is_terminal(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="credential JSON to create (must not exist)")
    ap.add_argument("--username", help="operator username (default: random op-xxxxxxxxxx)")
    ap.add_argument("--password-file", help="write the password here (0600) instead of stderr")
    args = ap.parse_args(argv)

    username = args.username or generate_username()
    if not re.match(r"^[a-z0-9][a-z0-9_.-]{2,31}$", username):
        ap.error("username must match ^[a-z0-9][a-z0-9_.-]{2,31}$")
    if not args.password_file and not _is_terminal(sys.stderr):
        ap.error("stderr is not an interactive terminal, so the password will not be printed "
                 "(it could end up in a log); pass --password-file PATH instead")
    password = generate_password()
    encoded = hash_password(password)
    _write_private(args.out, json.dumps({"username": username, "hash": encoded}) + "\n")
    if args.password_file:
        _write_private(args.password_file, f"username: {username}\npassword: {password}\n")
        print(f"operator username: {username}", file=sys.stderr)
        print(f"password written to {args.password_file} (mode 0600)", file=sys.stderr)
    else:
        print("", file=sys.stderr)
        print("Operator credential. Store it in your password manager now; it is shown once.",
              file=sys.stderr)
        print(f"  username: {username}", file=sys.stderr)
        print(f"  password: {password}", file=sys.stderr)
        print("", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

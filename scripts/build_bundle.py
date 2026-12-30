#!/usr/bin/env python3
"""Build the release bundle the instance installs.

    python3 scripts/build_bundle.py [--out-dir build] [--wheels-dir DIR]

The bundle is a reproducible tar.gz (sorted entries, fixed times and owners)
with the app, deploy/install.sh, the systemd unit and the argon2 wheels for
x86_64 and aarch64. Wheels are downloaded with pip for CPython 3.9 (Amazon
Linux 2023) unless --wheels-dir already holds them (as <dir>/<arch>/*.whl),
and every wheel must match deploy/instance-wheels.lock.

Prints one JSON line: {"path": ..., "sha256": ..., "key": "releases/<sha>.tar.gz"}
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess  # nosec B404 - fixed commands, no shell
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOCK = os.path.join(ROOT, "deploy", "instance-wheels.lock")
PLATFORMS = {"x86_64": "manylinux2014_x86_64", "aarch64": "manylinux2014_aarch64"}
APP_FILES_GLOB = ("honeypot",)
DEPLOY_FILES = ("deploy/install.sh", "deploy/honeypot.service")


def read_lock(path: str = LOCK) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {a: {} for a in PLATFORMS}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            arch, name, sha = line.split()
            out[arch][name] = sha
    return out


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def download_wheels(dest: str, lock: dict[str, dict[str, str]]) -> None:
    for arch, platform in PLATFORMS.items():
        d = os.path.join(dest, arch)
        os.makedirs(d, exist_ok=True)
        pins = sorted({n.split("-")[0].replace("_", "-") + "==" + n.split("-")[1]
                       for n in lock[arch]})
        subprocess.run(  # nosec B603 - fixed command, no shell
            [
                sys.executable,
                "-m",
                "pip",
                "download",
                "--quiet",
                "--no-deps",
                "--only-binary=:all:",
                "--platform",
                platform,
                "--python-version",
                "3.9",
                "--implementation",
                "cp",
                "--abi",
                "cp39",
                "--abi",
                "abi3",
                "--abi",
                "none",
                "-d",
                d,
                *pins,
            ],
            check=True,
        )


def verify_wheels(src: str, lock: dict[str, dict[str, str]]) -> list[tuple[str, str]]:
    """[(arcname, path)] of locked wheels; raises on a missing or changed file."""
    files: list[tuple[str, str]] = []
    for arch, wheels in lock.items():
        for name, sha in sorted(wheels.items()):
            path = os.path.join(src, arch, name)
            if not os.path.exists(path):
                raise SystemExit(f"missing wheel {arch}/{name}")
            got = sha256_file(path)
            if got != sha:
                raise SystemExit(f"hash mismatch for {arch}/{name}: {got}")
            files.append((f"wheels/{arch}/{name}", path))
    return files


def app_files() -> list[tuple[str, str]]:
    files: list[tuple[str, str]] = []
    for top in APP_FILES_GLOB:
        for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, top)):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            for fn in sorted(filenames):
                if fn.endswith((".pyc", ".pyo")):
                    continue
                path = os.path.join(dirpath, fn)
                files.append((os.path.relpath(path, ROOT).replace(os.sep, "/"), path))
    for rel in DEPLOY_FILES:
        files.append((rel, os.path.join(ROOT, *rel.split("/"))))
    return files


def build_tar(entries: list[tuple[str, str]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for arcname, path in sorted(entries):
            with open(path, "rb") as fh:
                data = fh.read()
            if arcname.endswith((".sh", ".py", ".service", ".css", ".lock", ".js", ".json", ".svg", ".html")):
                data = data.replace(b"\r\n", b"\n")  # Windows checkouts
            info = tarfile.TarInfo(arcname)
            info.size = len(data)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mode = 0o755 if arcname.endswith(".sh") else 0o644
            tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "build"))
    ap.add_argument("--wheels-dir", help="pre-downloaded wheels as <dir>/<arch>/*.whl")
    args = ap.parse_args(argv)
    lock = read_lock()
    with tempfile.TemporaryDirectory() as tmp:
        wheels_dir = args.wheels_dir
        if not wheels_dir:
            wheels_dir = os.path.join(tmp, "wheels")
            download_wheels(wheels_dir, lock)
        entries = app_files() + verify_wheels(wheels_dir, lock)
        body = build_tar(entries)
    sha = hashlib.sha256(body).hexdigest()
    os.makedirs(args.out_dir, exist_ok=True)
    path = os.path.join(args.out_dir, f"release-{sha}.tar.gz")
    with open(path, "wb") as fh:
        fh.write(body)
    print(json.dumps({"path": path, "sha256": sha, "key": f"releases/{sha}.tar.gz"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

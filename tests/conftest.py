from __future__ import annotations

import gzip
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scripts.make_credential import generate_password, hash_password  # noqa: E402


@pytest.fixture(scope="session")
def file_validator():
    import jsonschema
    from referencing import Registry, Resource

    rec = json.loads(pathlib.Path(os.path.join(ROOT, "schemas", "cygne-access-1.json")).read_text(encoding="utf-8"))
    f = json.loads(pathlib.Path(os.path.join(ROOT, "schemas", "cygne-access-1-file.json")).read_text(encoding="utf-8"))
    reg = Registry().with_resource(rec["$id"], Resource.from_contents(rec))
    return jsonschema.Draft202012Validator(f, registry=reg)


@pytest.fixture(scope="session")
def record_validator():
    import jsonschema

    rec = json.loads(pathlib.Path(os.path.join(ROOT, "schemas", "cygne-access-1.json")).read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(rec)


@pytest.fixture(scope="session")
def operator_secret():
    """A real 120 character password and its production-strength hash."""
    pw = generate_password()
    return {"username": "op-tester", "password": pw, "hash": hash_password(pw)}


@pytest.fixture(scope="session")
def tls_files(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not available")
    d = tmp_path_factory.mktemp("tls")
    cert, key = str(d / "cert.pem"), str(d / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=test",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


def read_gz_json(path):
    with open(path, "rb") as fh:
        return json.loads(gzip.decompress(fh.read()))

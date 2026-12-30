"""Detection rules: what a stored request means in ATT&CK, CWE and CVE terms.

rules.json is data shared with other projects (schemas/cygne-rules-1.json).
A rule matches when any of its patterns does. Matching runs on the masked,
stored row and nothing else, so running it again on the same row always
gives the same answer; the record checks and the reporting function do that.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote_plus

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json")
EVIDENCE_MAX = 160
FIELD_MAX = 8192
SEP = "\0"  # between values: a line break would look like an injected command


def _decoded(s: str) -> str:
    for _ in range(3):
        new = unquote_plus(s, "latin-1")
        if new == s:
            break
        s = new
    return s


class Rules:
    def __init__(self, doc: Mapping[str, Any]) -> None:
        self.version: str = str(doc["version"])
        self.rules: dict[str, dict[str, Any]] = {}
        self._compiled: list[tuple[dict[str, Any], list[tuple[str, Any]]]] = []
        for rule in doc["rules"]:
            if rule["id"] in self.rules:
                raise ValueError("repeated rule id " + rule["id"])
            self.rules[rule["id"]] = rule
            self._compiled.append(
                (rule, [(m["field"], re.compile(m["regex"], re.IGNORECASE | re.DOTALL)) for m in rule["match"]])
            )

    def match(self, row: Mapping[str, Any]) -> list[dict[str, Any]]:
        """[{"id", "version", "field", "match"}] for a stored row, in id order."""
        fields = _Fields(row)
        out = []
        for rule, patterns in self._compiled:
            for field, rx in patterns:
                m = rx.search(fields.get(field))
                if m:
                    out.append({"id": rule["id"], "version": rule["version"], "field": field,
                                "match": m.group(0)[:EVIDENCE_MAX]})
                    break
        return out


class _Fields:
    def __init__(self, row: Mapping[str, Any]) -> None:
        self.row = row
        self._cache: dict[str, str] = {}

    def get(self, name: str) -> str:
        if name not in self._cache:
            self._cache[name] = self._make(name)[:FIELD_MAX * 4]
        return self._cache[name]

    def _headers(self) -> list[tuple[str, str]]:
        try:
            return [(str(k), str(v)) for k, v in json.loads(self.row.get("headers_json") or "[]")]
        except (ValueError, TypeError):
            return []

    def _make(self, name: str) -> str:
        row = self.row
        path, query = str(row.get("path") or "")[:FIELD_MAX], str(row.get("query") or "")[:FIELD_MAX]
        if name == "raw_path":
            return path
        if name == "raw_target":
            return path + ("?" + query if query else "")
        if name == "path":
            return _decoded(path)
        if name == "target":
            return _decoded(path) + ("?" + _decoded(query) if query else "")
        if name == "post_path":
            return _decoded(path) if row.get("method") == "POST" else ""
        if name == "body":
            body = row.get("body_sample") or b""
            text = body.decode("latin-1") if isinstance(body, (bytes, bytearray)) else str(body)
            return text + ("\n" + _decoded(text) if "%" in text else "")
        if name == "headers":
            return SEP.join(v for _, v in self._headers())[:FIELD_MAX]
        if name.startswith("header:"):
            return "\n".join(v for k, v in self._headers() if k.lower() == name[7:])
        if name == "any":
            return SEP.join((self.get("target"), self.get("headers"), self.get("body")))
        if name in ("canary", "route"):
            return str(row.get(name) or "")
        raise ValueError("unknown rule field " + name)


_default: Rules | None = None


def load(path: str = PATH) -> Rules:
    """The shipped rules, read once."""
    global _default
    if path != PATH:
        with open(path, encoding="utf-8") as fh:
            return Rules(json.load(fh))
    if _default is None:
        with open(PATH, encoding="utf-8") as fh:
            _default = Rules(json.load(fh))
    return _default

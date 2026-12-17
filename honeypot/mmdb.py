"""MaxMind DB (MMDB) file reader, Python 3.9 standard library only.

Task 4 implements this to the MaxMind DB format spec (metadata section,
binary search tree for IPv4 and IPv6, data section decoder). Reader(path)
loads the file; get(ip) returns the decoded record (a dict) or None when the
address is not in the database. A corrupt file raises ValueError from the
constructor, never from get on a valid address.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class Reader:
    def __init__(self, path: str) -> None:
        self.path = path

    def get(self, ip: str) -> Optional[Dict[str, Any]]:
        """The record for ip, or None. Stub: None."""
        return None

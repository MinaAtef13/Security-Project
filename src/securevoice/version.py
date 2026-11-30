"""SecureVoice version and build identifier.

BUILD_ID is a content hash of the installed securevoice package source (all *.py files, sorted
by path, line endings normalised). Two laptops run the same code exactly when their build IDs
match. The secure handshake exchanges it in HELLO/HELLO_ACK and refuses a mismatch, so every
laptop in the lab must be installed from the same release package.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path

__version__ = "0.3.0"
_PKG = Path(__file__).resolve().parent


@lru_cache(maxsize=1)
def build_id() -> str:
    h = hashlib.sha256(b"securevoice-build|")
    for path in sorted(_PKG.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(_PKG).as_posix().encode()
        data = path.read_bytes().replace(b"\r\n", b"\n")
        h.update(len(rel).to_bytes(4, "big") + rel + len(data).to_bytes(8, "big") + data)
    return h.hexdigest()[:12]


def version_string() -> str:
    return f"{__version__}+{build_id()}"

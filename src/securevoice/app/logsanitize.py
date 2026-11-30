"""Log sanitizer: defence in depth so no key-like material reaches a visible or exported log.

SecureVoice never logs secrets by design; this additionally masks long hex or
base64 runs (>= 32 characters), which is where key material would show up.
"""

from __future__ import annotations

import re

_HEX = re.compile(r"\b[0-9A-Fa-f]{32,}\b")
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}")


def sanitize(text: str) -> str:
    text = _HEX.sub("[redacted]", text)
    return _B64.sub("[redacted]", text)

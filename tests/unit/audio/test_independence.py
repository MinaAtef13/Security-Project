"""AU-15: the audio package must not depend on networking, crypto or GUI code."""

import ast
from pathlib import Path

import securevoice.audio as audio_pkg

FORBIDDEN = ("securevoice.crypto", "securevoice.net", "securevoice.protocol", "securevoice.gui",
             "securevoice.app", "cryptography", "socket", "PySide6", "ssl")


def test_au15_audio_package_imports_are_independent():
    """AU-15 — Audio package does not import network or crypto layers

    Expected: No forbidden imports found (offenders list empty)"""
    pkg_dir = Path(audio_pkg.__file__).parent
    offenders = []
    for py in pkg_dir.glob("*.py"):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for n in names:
                if any(n == f or n.startswith(f + ".") for f in FORBIDDEN):
                    offenders.append(f"{py.name}: {n}")
    assert offenders == []

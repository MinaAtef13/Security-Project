"""Install preflight (standard library only; run with the base Python by deploy\\install.cmd).

Checks before anything is installed:
  * CPython 3.12, 64-bit
  * the release folder path is short enough: PySide6 contains files ~175 characters deep below
    .venv\\, so with Windows' 260-character path limit the folder path must be <= 80 characters
    (unless LongPathsEnabled = 1). Example of a good location: C:\\SecureVoice-0.3.0-<build>
  * wheelhouse\\ with the pinned wheels is present
Exit code 0 = OK, 1 = problem (message printed).
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

MAX_ROOT = 80


def long_paths_enabled() -> bool:
    if sys.platform != "win32":
        return True
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as k:
            return winreg.QueryValueEx(k, "LongPathsEnabled")[0] == 1
    except OSError:
        return False


def check(root: Path) -> list[str]:
    problems = []
    if sys.version_info[:2] != (3, 12) or struct.calcsize("P") * 8 != 64:
        problems.append(f"Python 3.12 64-bit required, found {sys.version.split()[0]} {struct.calcsize('P') * 8}-bit")
    n = len(str(root))
    if n > MAX_ROOT and not long_paths_enabled():
        problems.append(f"the release folder path is {n} characters ({root}); Windows' 260-character limit needs "
                        f"<= {MAX_ROOT}. Move/unzip the folder closer to the drive root, e.g. C:\\{root.name}")
    if not list((root / "wheelhouse").glob("*.whl")):
        problems.append("wheelhouse\\ is missing or empty: this is not a complete release package")
    return problems


def main() -> int:
    root = Path(os.getcwd()).resolve()
    problems = check(root)
    for p in problems:
        print(f"PREFLIGHT ERROR: {p}")
    if not problems:
        print(f"preflight OK: Python {sys.version.split()[0]}, folder {root} ({len(str(root))} characters)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

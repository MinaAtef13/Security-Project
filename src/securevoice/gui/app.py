"""Entry point:  python -m securevoice.gui [--role source|destination|relay] [--lan] [--dark|--light]"""

from __future__ import annotations

import argparse
import sys

from PySide6.QtWidgets import QApplication

from .main_window import MainWindow
from .theme import apply_theme


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="securevoice.gui")
    p.add_argument("--role", choices=["source", "destination", "relay"])
    p.add_argument("--lan", action="store_true")
    scheme = p.add_mutually_exclusive_group()
    scheme.add_argument("--dark", action="store_true")
    scheme.add_argument("--light", action="store_true")
    args = p.parse_args(argv)
    app = QApplication.instance() or QApplication(sys.argv[:1])
    apply_theme(app, dark=True if args.dark else (False if args.light else None))
    win = MainWindow()
    win.resize(1200, 880)
    if args.role:
        win.open_role(args.role, args.lan)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

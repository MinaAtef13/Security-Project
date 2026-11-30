"""Redact lab evidence before it leaves the laptop or goes into the report.

  .venv\\Scripts\\python.exe tools\\redact_evidence.py <file-or-folder> [...] --out results\\physical\\<run>\\redacted

Applies to .txt/.log/.json/.csv/.md files (images are copied unchanged - check screenshots by eye):
  * long hex / base64 runs (>= 32 characters, e.g. keys, salts, previews) -> [redacted]
    (the same sanitiser as the GUI log, securevoice.app.logsanitize)
  * Windows user-profile paths C:\\Users\\<name>\\ -> C:\\Users\\<user>\\
  * the computer name and the signed-in user name -> <host> / <user>
  * --mask-ip additionally masks the last two octets of IPv4 addresses (a.b.x.x)
Key fingerprints (19 characters) and session ids (16 hex) stay readable: they are public and needed
to show that both endpoints used the same bundle. .svkey files are refused, never copied.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from securevoice.app.logsanitize import sanitize  # noqa: E402

TEXT = {".txt", ".log", ".json", ".csv", ".md", ".jsonl"}
PROFILE = re.compile(r"([A-Za-z]:\\+Users\\+)([^\\/\"']+)", re.IGNORECASE)
IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def redact_text(text: str, mask_ip: bool = False, names: tuple[str, ...] = ()) -> str:
    text = sanitize(text)
    text = PROFILE.sub(lambda m: m.group(1) + "<user>", text)
    for n, repl in names:
        if n and len(n) >= 3:
            text = re.sub(re.escape(n), repl, text, flags=re.IGNORECASE)
    if mask_ip:
        text = IPV4.sub(lambda m: f"{m.group(1)}.{m.group(2)}.x.x" if m.group(1) != "127" else m.group(0), text)
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--mask-ip", action="store_true")
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    names = ((platform.node(), "<host>"), (os.environ.get("USERNAME", ""), "<user>"))
    files = []
    for item in args.inputs:
        p = Path(item)
        files += [(f, f.relative_to(p)) for f in p.rglob("*") if f.is_file()] if p.is_dir() else [(p, Path(p.name))]
    n_text = n_copy = 0
    for src, rel in files:
        if src.suffix.lower() == ".svkey":
            print(f"REFUSED (key bundle): {src}")
            continue
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.suffix.lower() in TEXT:
            dst.write_text(redact_text(src.read_text(encoding="utf-8", errors="replace"), args.mask_ip, names),
                           encoding="utf-8", newline="\n")
            n_text += 1
        else:
            shutil.copy2(src, dst)
            n_copy += 1
    print(f"redacted {n_text} text file(s), copied {n_copy} other file(s) to {out}")
    if n_copy:
        print("check copied images/screenshots by eye before sharing them")
    return 0


if __name__ == "__main__":
    sys.exit(main())

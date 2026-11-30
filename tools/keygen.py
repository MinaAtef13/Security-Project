"""Create / inspect SecureVoice v2 key bundles (.svkey).

  .venv\\Scripts\\python.exe tools\\keygen.py new keys\\lab.svkey
  .venv\\Scripts\\python.exe tools\\keygen.py new keys\\demo.svkey --s2d 7 3 SECUREVOICE --d2s 11 5 "CRYPTOGRAPHY LAB"
  .venv\\Scripts\\python.exe tools\\keygen.py show keys\\lab.svkey            (fingerprint only)
  .venv\\Scripts\\python.exe tools\\keygen.py show keys\\lab.svkey --reveal-classical

Copy the bundle by USB to the Source and Destination laptops ONLY (never the
MITM laptop). The AES master key is never printed. keys/ and *.svkey are
git-ignored. Delete lab bundles after the lab.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from securevoice.crypto.keys import ClassicalParams, KeyBundleError, generate_bundle, load_bundle, save_bundle  # noqa: E402


def params(values):
    if values is None:
        return None
    a, b, keyword = values
    return ClassicalParams(int(a), int(b), keyword)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new")
    n.add_argument("path")
    n.add_argument("--s2d", nargs=3, metavar=("A", "B", "KEYWORD"), help="explicit Affine a, b and Playfair keyword")
    n.add_argument("--d2s", nargs=3, metavar=("A", "B", "KEYWORD"))
    n.add_argument("--overwrite", action="store_true")
    s = sub.add_parser("show")
    s.add_argument("path")
    s.add_argument("--reveal-classical", action="store_true", help="print the (educational) classical parameters")
    args = p.parse_args(argv)
    try:
        if args.cmd == "new":
            bundle = generate_bundle(params(args.s2d), params(args.d2s))
            Path(args.path).parent.mkdir(parents=True, exist_ok=True)
            save_bundle(args.path, bundle, overwrite=args.overwrite)
            print(f"wrote {args.path}; fingerprint {bundle.fingerprint}")
            print("Copy it to the Source and Destination laptops only (USB). Never to the MITM laptop.")
            return 0
        bundle = load_bundle(args.path)
        print(f"{args.path}: valid v2 bundle; fingerprint {bundle.fingerprint}")
        if args.reveal_classical:
            for name in ("s2d", "d2s"):
                cp = bundle.params_for(name)
                rows = " / ".join(cp.playfair_matrix[i:i + 5] for i in range(0, 25, 5))
                print(f"  {name}: affine a={cp.affine_a} b={cp.affine_b}; playfair matrix {rows}")
        return 0
    except FileExistsError:
        print(f"ERROR: {args.path} exists (use --overwrite)")
        return 1
    except (KeyBundleError, ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

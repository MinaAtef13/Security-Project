"""Build the offline Windows release package for the lab laptops (Phase 8, decision D1).

  .venv\\Scripts\\python.exe tools\\package_release.py                 (download/reuse wheels, build folder + zip)
  .venv\\Scripts\\python.exe tools\\package_release.py --no-wheels --no-zip --out <dir>   (tests)

Output: dist\\SecureVoice-<version>-<build>\\ (and a .zip of it) containing
  src\\, tools\\, deploy\\ (install / run / firewall scripts), docs\\, tests\\, README.md,
  requirements*.txt, pyproject.toml, wheelhouse\\ (pinned wheels for an offline pip install),
  BUILD.json (version, build id, file count) and SHA256SUMS.txt (every file).
The build REFUSES to run if any key bundle (*.svkey) or keys\\ folder is found among the files it
would package: endpoint secrets are provisioned separately (USB to Source and Destination only).
Plaintext audio (*.wav), recordings, captures, results and caches are never packaged.
An optional Python installer supplied by the user can be added with --python-installer.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from securevoice.version import __version__, build_id  # noqa: E402

INCLUDE_DIRS = ["src", "tools", "deploy", "docs", "tests"]
INCLUDE_FILES = ["README.md", "requirements.txt", "requirements-dev.txt", "pyproject.toml"]
SKIP_PARTS = {"__pycache__", ".pytest_cache", ".venv", "dist", "wheelhouse", "reports", "results", "recordings",
              "captures", "lab_output"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".wav"}


class PackagingError(Exception):
    pass


def collect(root: Path) -> list[Path]:
    """Files to package (relative paths). Raises PackagingError if any key material is present."""
    files: list[Path] = []
    for name in INCLUDE_FILES:
        if (root / name).is_file():
            files.append(Path(name))
    for d in INCLUDE_DIRS:
        base = root / d
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root)
            if p.suffix.lower() == ".svkey" or "keys" in rel.parts[:-1]:
                raise PackagingError(f"refusing to package key material: {rel} (remove it; keys are provisioned "
                                     "separately, never inside the release)")
            if SKIP_PARTS.intersection(rel.parts) or p.suffix.lower() in SKIP_SUFFIXES:
                continue
            files.append(rel)
    return files


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download_wheels(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "pip", "download", "-r", str(ROOT / "requirements-dev.txt"), "-d", str(dest),
           "--only-binary=:all:", "--platform", "win_amd64", "--python-version", "3.12", "--implementation", "cp"]
    print(">", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)


def write_manifest(out: Path) -> int:
    lines = []
    for p in sorted(out.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS.txt":
            lines.append(f"{sha256(p)}  {p.relative_to(out).as_posix()}")
    (out / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return len(lines)


def verify_manifest(root: Path) -> list[str]:
    """Problems found when checking root/SHA256SUMS.txt (empty list = every file intact)."""
    problems = []
    manifest = root / "SHA256SUMS.txt"
    if not manifest.exists():
        return ["SHA256SUMS.txt not found"]
    listed = set()
    for line in manifest.read_text(encoding="utf-8").splitlines():
        digest, _, rel = line.partition("  ")
        listed.add(rel)
        p = root / rel
        if not p.exists():
            problems.append(f"missing: {rel}")
        elif sha256(p) != digest:
            problems.append(f"modified: {rel}")
    for p in root.rglob("*"):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and p.name != "SHA256SUMS.txt" and rel not in listed and not SKIP_PARTS.intersection(p.relative_to(root).parts) \
                and not rel.startswith(("recordings/", "keys/")) and p.suffix not in (".pyc",):
            problems.append(f"unexpected file: {rel}")
    return problems


def build(out_root: Path, wheels: bool, wheelhouse: Path, make_zip: bool, python_installer: str | None,
          root: Path = ROOT) -> Path:
    files = collect(root)
    bid = build_id()
    out = out_root / f"SecureVoice-{__version__}-{bid}"
    if out.exists():
        shutil.rmtree(out)
    for rel in files:
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / rel, dst)
    if wheels:
        if not any(wheelhouse.glob("*.whl")):
            download_wheels(wheelhouse)
        shutil.copytree(wheelhouse, out / "wheelhouse")
    if python_installer:
        shutil.copy2(python_installer, out / Path(python_installer).name)
    info = {"name": "SecureVoice", "version": __version__, "build_id": bid,
            "created": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "python_required": "CPython 3.12 64-bit (tested 3.12.10)", "wheels_included": wheels,
            "python_installer_included": bool(python_installer), "files": len(files),
            "keys_included": False, "note": "Provision the .svkey separately to Source and Destination only."}
    (out / "BUILD.json").write_text(json.dumps(info, indent=1), encoding="utf-8", newline="\n")
    n = write_manifest(out)
    print(f"package: {out} ({n} files, build {__version__}+{bid})")
    if make_zip:
        z = shutil.make_archive(str(out), "zip", root_dir=out.parent, base_dir=out.name)
        print(f"zip: {z} ({Path(z).stat().st_size / 2**20:.1f} MB) sha256 {sha256(Path(z))}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "dist"))
    ap.add_argument("--wheelhouse", default=str(ROOT / "wheelhouse"), help="local wheel cache (downloaded if empty)")
    ap.add_argument("--no-wheels", action="store_true")
    ap.add_argument("--no-zip", action="store_true")
    ap.add_argument("--python-installer", help="optional python-3.12.x-amd64.exe supplied by you")
    args = ap.parse_args(argv)
    try:
        build(Path(args.out), not args.no_wheels, Path(args.wheelhouse), not args.no_zip, args.python_installer)
    except PackagingError as exc:
        print(f"ERROR: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

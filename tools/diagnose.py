"""SecureVoice lab diagnostics (offline). Prints PASS / WARN / FAIL lines; exit code 1 on any FAIL.

  .venv\\Scripts\\python.exe tools\\diagnose.py                    environment + network + keys summary
  .venv\\Scripts\\python.exe tools\\diagnose.py --verify           + release package integrity (SHA256SUMS, build id)
  .venv\\Scripts\\python.exe tools\\diagnose.py --role relay       FAIL if any .svkey is present on this laptop
  .venv\\Scripts\\python.exe tools\\diagnose.py --tone --mic       + 1 s quiet test tone, 3 s microphone level
  .venv\\Scripts\\python.exe tools\\diagnose.py --port 50020 --json diag.json

Checks: Python version/bitness; package versions; build id (compare it on all three laptops);
audio devices and 16 kHz mono support; IPv4 interfaces; Windows network profile (must be Private);
SecureVoice firewall rule; whether the lab port is free; key bundles found (never their content).
The microphone check records 3 s into memory only and prints the level; nothing is saved.
"""

from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import os
import platform
import socket
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from securevoice.version import build_id, version_string  # noqa: E402

RESULTS: list[dict] = []


def report(status: str, check: str, detail: str) -> None:
    RESULTS.append({"status": status, "check": check, "detail": detail})
    print(f"[{status:4}] {check}: {detail}", flush=True)


def check_python() -> None:
    v = sys.version_info
    bits = struct.calcsize("P") * 8
    ok = (v.major, v.minor) == (3, 12) and bits == 64
    report("PASS" if ok else "FAIL", "python", f"{platform.python_version()} {bits}-bit at {sys.executable}")


def check_packages() -> None:
    want = {}
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if "==" in line:
            name, ver = line.split("==", 1)
            want[name.strip()] = ver.strip()
    for name, ver in want.items():
        try:
            have = md.version(name)
        except md.PackageNotFoundError:
            report("FAIL", f"package {name}", f"not installed (need {ver})")
            continue
        report("PASS" if have == ver else "FAIL", f"package {name}", f"{have} (pinned {ver})")


def check_build(verify: bool) -> None:
    report("INFO", "build", f"{version_string()}  <- must be identical on Source, relay and Destination")
    info_path = ROOT / "BUILD.json"
    if not info_path.exists():
        report("WARN" if verify else "INFO", "release package", "BUILD.json not found (development tree, not a release)")
        return
    info = json.loads(info_path.read_text(encoding="utf-8"))
    report("PASS" if info.get("build_id") == build_id() else "FAIL", "build id",
           f"BUILD.json {info.get('build_id')} vs installed code {build_id()}")
    if verify:
        sys.path.insert(0, str(ROOT / "tools"))
        from package_release import verify_manifest  # noqa: PLC0415
        problems = verify_manifest(ROOT)
        report("PASS" if not problems else "FAIL", "package integrity",
               "all files match SHA256SUMS.txt" if not problems else "; ".join(problems[:5]))


def check_audio(tone: bool, mic: bool) -> None:
    try:
        import sounddevice as sd  # noqa: PLC0415
        from securevoice.audio import AudioFormat, describe_devices, select_stream_settings  # noqa: PLC0415
    except Exception as exc:  # pragma: no cover - environment specific
        report("FAIL", "audio", f"cannot load sounddevice/PortAudio: {exc}")
        return
    report("INFO", "PortAudio", sd.get_portaudio_version()[1])
    fmt = AudioFormat()
    for line in describe_devices().splitlines():
        print("        " + line)
    for kind in ("input", "output"):
        try:
            s = select_stream_settings(fmt, kind)
            report("PASS", f"default {kind}", f"device {s.device} via {s.hostapi} accepts 16 kHz mono int16")
        except Exception as exc:
            report("FAIL", f"default {kind}", str(exc))
    if tone:
        try:
            from securevoice.audio import MemorySource, SpeakerSink  # noqa: PLC0415
            from securevoice.audio import synthetic as syn  # noqa: PLC0415
            src, spk = MemorySource(syn.sine_tone(440, 1.0, amplitude=0.1), fmt), SpeakerSink(fmt)
            spk.start(); src.start()
            while (c := src.read_chunk(0.1)) is not None:
                spk.write_chunk(c)
            spk.drain(timeout=3)
            u = spk.stats.underruns
            spk.close()
            report("PASS", "speaker tone", f"1 s 440 Hz tone played (underruns {u}); did you hear it?")
        except Exception as exc:
            report("FAIL", "speaker tone", str(exc))
    if mic:
        try:
            from securevoice.audio import MicrophoneSource  # noqa: PLC0415
            from securevoice.audio.pcm import peak_dbfs  # noqa: PLC0415
            m = MicrophoneSource(fmt)
            m.start()
            peaks = []
            for _ in range(150):
                c = m.read_chunk(0.5)
                if c:
                    peaks.append(peak_dbfs(c))
            m.close()
            top = max(peaks) if peaks else float("-inf")
            st = "PASS" if top > -60 else "WARN"
            report(st, "microphone level", f"peak {top:.1f} dBFS over 3 s (speak during the test; "
                                           "below -60 dBFS check Windows microphone privacy and the input device)")
        except Exception as exc:
            report("FAIL", "microphone", str(exc))


def _ps(cmd: str) -> str:
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True, timeout=20)
        return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def check_network(port: int) -> None:
    from securevoice.app.netinfo import local_ipv4_addresses  # noqa: PLC0415
    addrs = local_ipv4_addresses()
    lab = [a for a in addrs if not a[0].startswith("127.")]
    report("PASS" if lab else "WARN", "IPv4 interfaces", ", ".join(f"{ip} ({label})" for ip, label in addrs) or "none")
    if sys.platform == "win32":
        prof = _ps("Get-NetConnectionProfile | ForEach-Object { $_.InterfaceAlias + '=' + $_.NetworkCategory }")
        public = [p for p in prof.splitlines() if p.endswith("=Public")]
        report("WARN" if public else ("PASS" if prof else "INFO"), "network profile",
               (prof.replace("\n", ", ") or "unknown") + ("  -> set the lab network to Private" if public else ""))
        rule = _ps("Get-NetFirewallRule -Group 'SecureVoice lab' -ErrorAction SilentlyContinue | "
                   "ForEach-Object { $_.DisplayName + ' enabled=' + $_.Enabled }")
        report("PASS" if rule else "WARN", "firewall rule",
               rule or "no 'SecureVoice lab' rule (Destination/relay: run deploy\\firewall_open.ps1 as administrator)")
    for ip in ["127.0.0.1"] + [a[0] for a in lab]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind((ip, port))
            report("PASS", f"port {port} on {ip}", "free")
        except OSError as exc:
            report("WARN", f"port {port} on {ip}", f"in use or not bindable ({exc.strerror or exc})")
        finally:
            s.close()


def check_keys(role: str | None) -> None:
    places = [ROOT, ROOT / "keys", Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SecureVoice" / "keys",
              Path.home() / "Desktop", Path.home() / "Documents", Path.home() / "Downloads"]
    if os.environ.get("SV_DIAG_KEY_DIRS"):   # tests: search only these folders
        places = [Path(p) for p in os.environ["SV_DIAG_KEY_DIRS"].split(os.pathsep)]
    found = []
    for base in places:
        if base.exists():
            pattern = "*.svkey" if base != ROOT else "**/*.svkey"
            found += [str(p) for p in base.glob(pattern) if ".venv" not in p.parts]
    found = sorted(set(found))
    if role == "relay":
        report("FAIL" if found else "PASS", "no keys on relay",
               ("key bundles found on the RELAY laptop - delete them: " + "; ".join(found)) if found else
               "no .svkey found in the usual places")
    else:
        report("INFO", "key bundles found", f"{len(found)} (" + "; ".join(found) + ")" if found else
               "none found (Source/Destination: copy the lab .svkey by USB)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verify", action="store_true", help="verify the release package against SHA256SUMS.txt")
    ap.add_argument("--role", choices=["source", "relay", "destination"])
    ap.add_argument("--port", type=int, default=50020)
    ap.add_argument("--tone", action="store_true")
    ap.add_argument("--mic", action="store_true")
    ap.add_argument("--quick", action="store_true", help="skip audio and network checks")
    ap.add_argument("--json", help="also write the results as JSON (evidence)")
    args = ap.parse_args(argv)
    print(f"SecureVoice diagnostics - {version_string()} - {platform.node() and 'this laptop'}")
    check_python()
    check_packages()
    check_build(args.verify)
    if not args.quick:
        check_audio(args.tone, args.mic)
        check_network(args.port)
    check_keys(args.role)
    fails = [r for r in RESULTS if r["status"] == "FAIL"]
    print(f"\nSUMMARY: {len(fails)} FAIL, {sum(r['status'] == 'WARN' for r in RESULTS)} WARN, "
          f"{sum(r['status'] == 'PASS' for r in RESULTS)} PASS")
    if args.json:
        Path(args.json).write_text(json.dumps({"build": version_string(), "role": args.role, "results": RESULTS},
                                              indent=1), encoding="utf-8", newline="\n")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

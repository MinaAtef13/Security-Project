"""Three-role rehearsal on one laptop: Destination, keyless Lab relay and Source as three independent
OS processes on 127.0.0.1, real-time paced WAV audio in BOTH directions (default about 60 s each).

Order (same as the physical lab): Destination listens -> relay starts (listens for the Source; it
connects to the Destination when the Source arrives) -> Source connects to the relay.
For every scenario a folder is written with each process's console log, per-second metrics CSVs,
the relay evidence JSON and summary.json. A throwaway key bundle is created in a temporary folder,
given ONLY to the two endpoint processes, and deleted afterwards (never written to results/).

  .venv\\Scripts\\python.exe tools\\experiments\\rehearsal_3proc.py                       (AC-0, 60 s)
  .venv\\Scripts\\python.exe tools\\experiments\\rehearsal_3proc.py --scenarios AC-0 AC-1 AC-3 AC-4 --seconds 60
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, run_dir, write_meta  # noqa: E402

from securevoice.audio import AudioFormat, load_wav, write_wav  # noqa: E402
from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.crypto.keys import generate_bundle, save_bundle  # noqa: E402

DEMO = ROOT / "tools" / "net_demo.py"
RELAY = ROOT / "tools" / "lab_relay.py"
FMT = AudioFormat()
CHUNK = FMT.bytes_per_chunk
ATTACK_ARGS = {"AC-1": ["--frame", "500", "--count", "3"], "AC-2": ["--frame", "500", "--count", "3"],
               "AC-3": ["--frame", "500", "--count", "3"], "AC-4": ["--frame", "500", "--count", "3"],
               "AC-5": ["--frame", "500", "--count", "1", "--delay-ms", "300"],
               "AC-10": ["--frame", "500", "--count", "1"]}


def py(*a):
    return [sys.executable, "-u", *map(str, a)]


def start_until(cmd, marker, log_path):
    fh = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    lines = []
    while True:
        line = proc.stdout.readline()
        if not line:
            fh.write("".join(lines))
            fh.close()
            raise RuntimeError(f"process ended before {marker!r}: {''.join(lines)}")
        lines.append(line)
        if marker in line:
            fh.write("".join(lines))
            fh.flush()
            return proc, fh, line


def finish(proc, fh, timeout):
    out = proc.communicate(timeout=timeout)[0]
    fh.write(out)
    fh.close()
    return proc.returncode


def stat(text, name):
    v = re.findall(rf"\b{name}=(\d+)", text)
    return int(v[-1]) if v else None


def run_scenario(scn: str, seconds: float, out: Path, fixtures: dict, key: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    common = ["--key-file", key, "--timeout", str(seconds + 60)]
    t0 = time.monotonic()
    dest, dfh, line = start_until(
        py(DEMO, "listen", "--host", "127.0.0.1", "--port", "0", "--accept-timeout", "60", *common,
           "--source-wav", fixtures["down"], "--sink-wav", out / "rx_dest.wav", "--overwrite",
           "--metrics-csv", out / "destination_metrics.csv"), "LISTENING", out / "destination.log")
    dport = re.search(r":(\d+)", line).group(1)
    relay, rfh, line = start_until(
        py(RELAY, "--listen", "127.0.0.1:0", "--dest", f"127.0.0.1:{dport}", "--sessions", "1",
           "--duration", str(seconds + 90), "--metrics-csv", out / "relay_metrics.csv",
           "--evidence-out", out / "relay_evidence.json",
           *(["--scenario", scn, *ATTACK_ARGS.get(scn, [])] if scn != "AC-0" else [])),
        "Listening on", out / "relay.log")
    rport = re.search(r"Listening on 127\.0\.0\.1:(\d+)", line).group(1)
    with open(out / "source.log", "w", encoding="utf-8") as sfh:
        src = subprocess.run(py(DEMO, "connect", "--host", "127.0.0.1", "--port", rport, *common,
                                "--source-wav", fixtures["up"], "--sink-wav", out / "rx_src.wav", "--overwrite",
                                "--metrics-csv", out / "source_metrics.csv"),
                             stdout=sfh, stderr=subprocess.STDOUT, text=True, cwd=ROOT, timeout=seconds + 120)
    rc_dest = finish(dest, dfh, 60)
    rc_relay = finish(relay, rfh, 60)
    wall = time.monotonic() - t0
    up, down = load_wav(fixtures["up"], FMT)[0], load_wav(fixtures["down"], FMT)[0]
    rx_d = load_wav(out / "rx_dest.wav", FMT, strict=True)[0] if (out / "rx_dest.wav").exists() else b""
    rx_s = load_wav(out / "rx_src.wav", FMT, strict=True)[0] if (out / "rx_src.wav").exists() else b""
    for wav in (out / "rx_dest.wav", out / "rx_src.wav"):   # received audio is not kept in results/
        wav.unlink(missing_ok=True)
    dlog, slog = (out / "destination.log").read_text(encoding="utf-8"), (out / "source.log").read_text(encoding="utf-8")
    ev = json.loads((out / "relay_evidence.json").read_text(encoding="utf-8")) if (out / "relay_evidence.json").exists() else {}
    bpat = r"(?:BUILD|Build) (\d+\.\d+\.\d+\+[0-9a-f]{12})"
    builds = {"source": re.findall(bpat, slog)[:1], "destination": re.findall(bpat, dlog)[:1],
              "relay": re.findall(bpat, (out / "relay.log").read_text(encoding="utf-8"))[:1]}
    summary = {
        "scenario": scn, "seconds_requested": seconds, "wall_s": round(wall, 2),
        "exit_codes": {"source": src.returncode, "destination": rc_dest, "relay": rc_relay},
        "builds": {k: (v[0] if v else None) for k, v in builds.items()},
        "s2d_byte_exact": rx_d == up, "d2s_byte_exact": rx_s == down,
        "s2d_received_s": round(len(rx_d) / FMT.bytes_per_second, 2), "d2s_received_s": round(len(rx_s) / FMT.bytes_per_second, 2),
        "s2d_missing_chunks": (len(up) - len(rx_d)) // CHUNK, "d2s_missing_chunks": (len(down) - len(rx_s)) // CHUNK,
        "destination": {k: stat(dlog, k) for k in ("auth_failures", "seq_gaps", "seq_rejects", "send_dropped", "decode_errors")},
        "source": {k: stat(slog, k) for k in ("auth_failures", "seq_gaps", "seq_rejects", "send_dropped", "decode_errors")},
        "streams_complete": {"source": "STREAMS COMPLETE" in slog, "destination": "STREAMS COMPLETE" in dlog},
        "relay_sessions": ev.get("sessions"), "relay_rejected_clients": ev.get("rejected_clients"),
        "relay_wire_size": (ev.get("observer") or {}).get("most_common_wire_size"),
        "relay_entropy_bits_per_byte": (ev.get("observer") or {}).get("entropy_bits_per_byte"),
        "relay_events": [e["detail"] for e in ev.get("events", []) if e.get("kind") not in ("relay",)][:20],
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8", newline="\n")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenarios", nargs="*", default=["AC-0"])
    ap.add_argument("--seconds", type=float, default=60.0)
    ap.add_argument("--run-id")
    args = ap.parse_args(argv)
    out = run_dir("localhost", "rehearsal_3proc", args.run_id)
    tmp = Path(tempfile.mkdtemp(prefix="sv_rehearsal_"))
    try:
        key = tmp / "lab.svkey"
        save_bundle(key, generate_bundle())
        fixtures = {"up": tmp / "up.wav", "down": tmp / "down.wav"}
        write_wav(fixtures["up"], syn.speech_like(args.seconds), FMT)
        write_wav(fixtures["down"], syn.chirp(300, 3400, args.seconds, amplitude=0.3), FMT)
        results = []
        for scn in args.scenarios:
            s = run_scenario(scn, args.seconds, out / scn, fixtures, key)
            results.append(s)
            print(f"{scn}: exit {s['exit_codes']} S2D exact {s['s2d_byte_exact']} D2S exact {s['d2s_byte_exact']} "
                  f"dest {s['destination']} wall {s['wall_s']} s", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)   # throwaway key bundle and fixtures
    write_meta(out, experiment="rehearsal_3proc", seconds=args.seconds, scenarios=args.scenarios,
               topology="Destination (net_demo listen) <- Lab relay CLI (keyless) <- Source (net_demo connect), 127.0.0.1",
               audio="S2D synthetic speech-like WAV, D2S chirp WAV, real-time paced, drop_oldest send policy",
               attack_args=ATTACK_ARGS)
    (out / "all_summaries.json").write_text(json.dumps(results, indent=1), encoding="utf-8", newline="\n")
    print(f"rehearsal_3proc -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

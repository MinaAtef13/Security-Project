"""PM-8 latency with valid single-clock methods (see securevoice/perf/latency.py).

  run    : on THIS laptop, start Destination, optional keyless relay and Source as three processes on
           127.0.0.1 and measure:
             L1 one-way (normal mode; same-machine performance counter)
             L2 echo round trip (Destination --echo; durations only)
           --scenario AC-5 --delay-ms 300 validates the method: the injected relay delay must appear.
  analyze: physical lab. Copy tx.csv / rx.csv from the Source laptop and dwell.csv from the
           Destination laptop (both written by net_demo --timing-dir) into one folder, then
             latency_echo.py analyze --dir results\\physical\\<run>\\latency_echo
           Only the L2 echo method is valid there (two different clocks).

  .venv\\Scripts\\python.exe tools\\experiments\\latency_echo.py run [--seconds 30] [--no-relay]
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ROOT, run_dir, write_csv, write_meta  # noqa: E402

from securevoice.audio import AudioFormat, write_wav  # noqa: E402
from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.crypto.keys import generate_bundle, save_bundle  # noqa: E402
from securevoice.perf import latency as lat  # noqa: E402

DEMO = ROOT / "tools" / "net_demo.py"
RELAY = ROOT / "tools" / "lab_relay.py"
FMT = AudioFormat()


def py(*a):
    return [sys.executable, "-u", *map(str, a)]


def _start(cmd, marker, log):
    fh = open(log, "w", encoding="utf-8")
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    buf = []
    while True:
        line = p.stdout.readline()
        if not line:
            fh.write("".join(buf)); fh.close()
            raise RuntimeError(f"ended before {marker}: {''.join(buf)}")
        buf.append(line)
        if marker in line:
            fh.write("".join(buf)); fh.flush()
            return p, fh, line


def _finish(p, fh):
    fh.write(p.communicate(timeout=120)[0])
    fh.close()
    return p.returncode


def three_proc(out: Path, key: Path, wav: Path, seconds: float, echo: bool, relay_args: list[str] | None) -> dict:
    """Destination (echo or normal) <- [relay] <- Source; returns exit codes."""
    out.mkdir(parents=True, exist_ok=True)
    common = ["--key-file", key, "--timeout", str(seconds + 60)]
    dest_extra = ["--echo"] if echo else ["--sink-wav", out / "rx.wav", "--overwrite"]
    dest, dfh, line = _start(py(DEMO, "listen", "--host", "127.0.0.1", "--port", "0", "--accept-timeout", "60", *common,
                                *dest_extra, "--timing-dir", out / "dest"), "LISTENING", out / "destination.log")
    port = re.search(r":(\d+)", line).group(1)
    relay = rfh = None
    if relay_args is not None:
        relay, rfh, line = _start(py(RELAY, "--listen", "127.0.0.1:0", "--dest", f"127.0.0.1:{port}", "--sessions", "1",
                                     "--duration", str(seconds + 90), *relay_args), "Listening on", out / "relay.log")
        port = re.search(r"Listening on 127\.0\.0\.1:(\d+)", line).group(1)
    with open(out / "source.log", "w", encoding="utf-8") as fh:
        src = subprocess.run(py(DEMO, "connect", "--host", "127.0.0.1", "--port", port, *common, "--source-wav", wav,
                                "--timing-dir", out / "src"), stdout=fh, stderr=subprocess.STDOUT, text=True,
                             cwd=ROOT, timeout=seconds + 120)
    rc = {"source": src.returncode, "destination": _finish(dest, dfh)}
    if relay is not None:
        rc["relay"] = _finish(relay, rfh)
    (out / "rx.wav").unlink(missing_ok=True)
    return rc


def analyze_echo(folder: Path, out: Path, label: str) -> tuple[list[dict], list[dict]]:
    tx = lat.load_stamps(folder / "tx.csv")
    rx = lat.load_stamps(folder / "rx.csv")
    dwell = lat.load_dwell(folder / "dwell.csv")
    rows = lat.echo_round_trips(tx, rx, dwell)
    summ = lat.summary_rows(rows, ["rtt_ms", "dest_dwell_ms", "net_rtt_ms", "oneway_est_ms"], len(tx), label)
    return rows, summ


def cmd_run(args) -> int:
    out = run_dir("localhost", "latency", args.run_id)
    tmp = Path(tempfile.mkdtemp(prefix="sv_latency_"))
    summary, notes = [], {}
    try:
        key = tmp / "lab.svkey"
        save_bundle(key, generate_bundle())
        wav = tmp / "noise.wav"   # seeded low-level noise: every 20 ms chunk is unique (content-hash matching)
        write_wav(wav, syn.white_noise(args.seconds, amplitude=0.05, seed=88), FMT)
        relay = None if args.no_relay else []
        # L1: one-way, same machine
        d = out / "L1_oneway"
        rc = three_proc(d, key, wav, args.seconds, echo=False, relay_args=relay)
        tx, rx = lat.load_stamps(d / "src" / "tx.csv"), lat.load_stamps(d / "dest" / "rx.csv")
        rows = lat.oneway_same_machine(tx, rx)
        write_csv(d / "per_chunk.csv", rows)
        summary += lat.summary_rows(rows, ["oneway_ms"], len(tx), "L1 one-way (same machine)")
        notes["L1"] = {"exit_codes": rc, "uncertainty": lat.uncertainty_note("L1")}
        # L2: echo round trip
        d = out / "L2_echo"
        rc = three_proc(d, key, wav, args.seconds, echo=True, relay_args=relay)
        merged = d / "merged"
        merged.mkdir(exist_ok=True)
        for name, sub in (("tx.csv", "src"), ("rx.csv", "src"), ("dwell.csv", "dest")):
            shutil.copy(d / sub / name, merged / name)
        rows, summ = analyze_echo(merged, d, "L2 echo")
        write_csv(d / "per_chunk.csv", rows)
        summary += summ
        notes["L2"] = {"exit_codes": rc, "uncertainty": lat.uncertainty_note("L2")}
        # validation: known relay delay must show up in the echo RTT
        if not args.no_relay and args.validate:
            d = out / "L2_validation_AC5"
            rc = three_proc(d, key, wav, min(args.seconds, 15), echo=True,
                            relay_args=["--scenario", "AC-5", "--frame", "200", "--count", "1",
                                        "--delay-ms", str(args.delay_ms)])
            merged = d / "merged"
            merged.mkdir(exist_ok=True)
            for name, sub in (("tx.csv", "src"), ("rx.csv", "src"), ("dwell.csv", "dest")):
                shutil.copy(d / sub / name, merged / name)
            rows, summ = analyze_echo(merged, d, "L2 echo with AC-5 delay")
            write_csv(d / "per_chunk.csv", rows)
            summary += summ
            net = sorted(r["net_rtt_ms"] for r in rows if r["net_rtt_ms"] is not None)
            base = net[len(net) // 2]
            peak = max(net)
            notes["validation"] = {"exit_codes": rc, "injected_delay_ms": args.delay_ms, "median_net_rtt_ms": base,
                                   "max_net_rtt_ms": peak, "measured_increase_ms": round(peak - base, 2),
                                   "error_ms": round(peak - base - args.delay_ms, 2)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    write_csv(out / "summary.csv", summary)
    write_meta(out, experiment="latency", seconds=args.seconds, relay=not args.no_relay, notes=notes,
               audio="seeded white noise amplitude 0.05, real-time paced, 20 ms chunks")
    print(f"latency -> {out}")
    for s in summary:
        print(f"  {s['measure']:28} {s['field']:15} n={s['n']:5} median {s['median']:8.2f} ms  p95 {s['p95']:8.2f} ms")
    if "validation" in notes:
        print(f"  validation: {notes['validation']}")
    return 0


def cmd_analyze(args) -> int:
    folder = Path(args.dir)
    rows, summ = analyze_echo(folder, folder, args.label)
    write_csv(folder / "per_chunk.csv", rows)
    write_csv(folder / "summary.csv", summ)
    for s in summ:
        print(f"{s['field']:15} n={s['n']} median {s['median']:.2f} ms p95 {s['p95']:.2f} ms")
    print("uncertainty:", lat.uncertainty_note("L2"))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--seconds", type=float, default=30.0)
    r.add_argument("--no-relay", action="store_true")
    r.add_argument("--validate", action=argparse.BooleanOptionalAction, default=True)
    r.add_argument("--delay-ms", type=int, default=300)
    r.add_argument("--run-id")
    a = sub.add_parser("analyze")
    a.add_argument("--dir", required=True)
    a.add_argument("--label", default="L2 echo (physical)")
    args = ap.parse_args(argv)
    return cmd_run(args) if args.cmd == "run" else cmd_analyze(args)


if __name__ == "__main__":
    sys.exit(main())

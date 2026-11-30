"""SecureVoice LAB RELAY (command line): application-owned MITM simulation, keyless.

The Source must be deliberately configured to connect to this relay; the relay
connects onward to the configured Destination when the Source connects (after a valid
HELLO). Only SecureVoice traffic is relayed. There is no option to load endpoint keys.

  .venv\\Scripts\\python.exe tools\\lab_relay.py --listen 127.0.0.1:50021 --dest 127.0.0.1:50020
  .venv\\Scripts\\python.exe tools\\lab_relay.py --listen 127.0.0.1:50021 --dest 127.0.0.1:50020 --scenario AC-1 --frame 100 --count 3
  .venv\\Scripts\\python.exe tools\\lab_relay.py --listen 192.168.137.20:50021 --dest 192.168.137.30:50020 --sessions 1 --metrics-csv results\\relay_metrics.csv --evidence-out results\\relay_evidence.json
Scenarios: AC-0..AC-10 (see --list). Events and a summary are printed; with --capture-dir,
per-frame metadata (no plaintext, no keys) is written as JSONL. --sessions N exits after N
relayed sessions have ended; --duration is a hard time limit (0 = none).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from securevoice.lab.attacks import SCENARIOS, AttackSpec  # noqa: E402
from securevoice.lab.relay import BANNER, LabRelay, RelayConfig, RelayScopeError  # noqa: E402
from securevoice.net import NetError  # noqa: E402
from securevoice.perf.recorder import MetricsRecorder  # noqa: E402
from securevoice.version import version_string  # noqa: E402


def hostport(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    return host, int(port)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--listen", default="127.0.0.1:50021")
    p.add_argument("--dest", default="127.0.0.1:50020")
    p.add_argument("--scenario", default="AC-0", choices=sorted(SCENARIOS))
    p.add_argument("--direction", default="S2D", choices=["S2D", "D2S"])
    p.add_argument("--frame", type=int, default=50, help="first targeted audio frame (1-based)")
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--delay-ms", type=int, default=300)
    p.add_argument("--seed", type=int, default=401)
    p.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = no time limit)")
    p.add_argument("--sessions", type=int, default=0, help="stop after N relayed sessions have ended (0 = never)")
    p.add_argument("--capture-dir")
    p.add_argument("--metrics-csv", help="per-second CPU/memory and frame counters (relay-visible data only)")
    p.add_argument("--evidence-out", help="write the final relay snapshot (metadata only, no keys) as JSON")
    p.add_argument("--list", action="store_true")
    args = p.parse_args(argv)
    if args.list:
        for k, v in SCENARIOS.items():
            print(f"{k:6} {v}")
        return 0
    try:
        (lh, lp), (dh, dp) = hostport(args.listen), hostport(args.dest)
        relay = LabRelay(RelayConfig(lh, lp, dh, dp, capture_dir=args.capture_dir),
                         on_event=lambda e: print(f"{time.strftime('%H:%M:%S', time.localtime(e['t_wall']))} "
                                                  f"[{e['kind']}] {e['detail']}", flush=True))
        if args.scenario != "AC-0":
            relay.set_policy(AttackSpec(args.scenario, args.direction, args.frame, args.count, args.delay_ms, args.seed))
        print(f"{BANNER} Build {version_string()}.", flush=True)
        relay.start()
    except (RelayScopeError, NetError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 1
    rec = MetricsRecorder(args.metrics_csv, relay.metrics_row, label="relay").start() \
        if args.metrics_csv else None
    try:
        t_end = time.monotonic() + args.duration if args.duration else None
        while t_end is None or time.monotonic() < t_end:
            if args.sessions and relay.sessions_ended >= args.sessions:
                break
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    snap = relay.snapshot()
    if rec is not None:
        rec.stop()
    relay.stop()
    obs = snap["observer"]
    if args.evidence_out:
        Path(args.evidence_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.evidence_out).write_text(json.dumps(dict(snap, build=version_string()), indent=1, default=str),
                                           encoding="utf-8", newline="\n")
    print(json.dumps({k: obs[k] for k in ("frames", "bytes", "by_type", "most_common_wire_size",
                                          "entropy_bits_per_byte", "chi_square_uniform", "public_handshake")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

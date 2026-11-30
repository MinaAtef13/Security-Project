"""PM-7: detection rates of the controlled relay scenarios, measured from ENDPOINT evidence only.

For every scenario and seed, two real encrypted endpoints (in one process, on 127.0.0.1) stream
synthetic audio both ways through the keyless LabRelay with that scenario armed (S2D direction).
Per run we record what was injected and what the Destination detected, and whether handling was
safe (no unauthenticated or duplicated audio released; failures fail closed).

Detection rule per scenario (unit = what is counted):
  AC-0  passthrough       false positives = auth failures + replay rejects + gaps (should be 0)
  AC-1  bit flip           per frame: auth failure                         (injected = count)
  AC-2  header tamper      per frame: auth failure                         (injected = count)
  AC-3  replay             per frame: sequence/replay reject               (injected = count)
  AC-4  drop               per frame: reported gap                         (injected = count)
  AC-5  delay              not an integrity attack: audio must stay byte-exact; extra time reported
  AC-6  forged frame+BYE   per forged message: auth failure                (injected = 2 x count)
  AC-7  handshake tamper   per run: both endpoints refuse before any audio (injected = 1)
  AC-8  corrupt length     per run: Destination link fails safely, only pre-fault audio released
  AC-8K link kill          per run: both links end (closed/failed) and the Destination reports its stream incomplete
  AC-9  flood (60 forged)  per run: link aborted by the auth-failure limit
  AC-10 reorder            per frame: late older frame rejected            (injected = count)
95 % Wilson intervals are reported for every rate.

  .venv\\Scripts\\python.exe tools\\experiments\\detection_rates.py [--seeds 20 --count 3]
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import run_dir, write_csv, write_meta  # noqa: E402

from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.crypto.keys import generate_bundle  # noqa: E402
from securevoice.lab.attacks import AttackSpec  # noqa: E402
from securevoice.perf.stats import wilson  # noqa: E402
from securevoice.testing.relayrun import chunks_without, run_through_relay  # noqa: E402

UP = syn.speech_like(1.2)          # 60 chunks source -> destination
DOWN = syn.chirp(300, 3400, 0.4)   # 20 chunks destination -> source
SCEN = ["AC-0", "AC-1", "AC-2", "AC-3", "AC-4", "AC-5", "AC-6", "AC-7", "AC-8", "AC-8K", "AC-9", "AC-10"]


def evaluate(scn: str, start: int, count: int, r) -> dict:
    s = r.dest_stats
    af = s.auth_failures if s else 0
    rej = s.seq_rejects if s else 0
    gaps = s.seq_gaps if s else 0
    targeted = set(range(start, start + count))
    status = r.dest_conn.get("status", "none")
    row = {"auth_failures": af, "seq_rejects": rej, "seq_gaps": gaps, "dest_link": status,
           "src_link": r.src_conn.get("status", "none"), "elapsed_s": round(r.elapsed, 3)}
    if scn == "AC-0":
        inj, det = 0, 0
        safe = r.dest_data == UP and r.src_data == DOWN
        row["false_positives"] = af + rej + gaps
    elif scn in ("AC-1", "AC-2"):
        inj, det = count, af
        safe = r.dest_data == chunks_without(UP, targeted) and r.src_data == DOWN
    elif scn == "AC-3":
        inj, det = count, rej
        safe = r.dest_data == UP and af == 0
    elif scn == "AC-4":
        inj, det = count, gaps
        safe = r.dest_data == chunks_without(UP, targeted) and af == 0
    elif scn == "AC-5":
        inj, det = 0, 0
        safe = r.dest_data == UP and af + rej + gaps == 0
    elif scn == "AC-6":
        inj, det = 2 * count, af
        safe = r.dest_data == UP and not s.bye_reason == "fake!"
    elif scn == "AC-7":
        refused = bool(r.dest_error and "key confirmation failed" in r.dest_error
                       and r.src_error and "key confirmation failed" in r.src_error)
        inj, det = 1, int(refused)
        safe = r.dest_data == b"" and r.src_data == b""
    elif scn == "AC-8":
        inj = 1
        det = int(status == "failed" and "exceeds limit" in r.dest_conn.get("reason", ""))
        safe = r.dest_data == UP[:(start - 1) * 640]
    elif scn == "AC-8K":
        inj = 1
        # both links end (closed/failed) and the Destination's incoming stream is reported incomplete; the
        # Source may already have received the whole (shorter) D2S stream before the kill, which is not a miss
        det = int(status in ("closed", "failed") and row["src_link"] in ("closed", "failed") and not r.dest_finished)
        safe = UP.startswith(r.dest_data) and len(r.dest_data) <= (start - 1) * 640
    elif scn == "AC-9":
        inj = 1
        det = int(status == "failed" and "too many authentication failures" in r.dest_conn.get("reason", ""))
        safe = UP.startswith(r.dest_data)
    elif scn == "AC-10":
        inj, det = count, rej
        safe = r.dest_data == chunks_without(UP, {start}) and af == 0   # the late (older) frame is never played
    else:
        raise ValueError(scn)
    row.update(injected=inj, detected=min(det, inj) if inj else det, safe_handling=bool(safe))
    return row


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--count", type=int, default=3)
    ap.add_argument("--scenarios", nargs="*", default=SCEN)
    ap.add_argument("--run-id")
    args = ap.parse_args(argv)
    out = run_dir("localhost", "detection_rates", args.run_id)
    runs = []
    for scn in args.scenarios:
        for seed in range(1, args.seeds + 1):
            rng = random.Random(seed * 7919 + len(scn))
            start = rng.randint(5, 40)
            count = 1 if scn in ("AC-7", "AC-8", "AC-8K", "AC-9") else (1 if scn == "AC-10" else args.count)
            spec = None if scn == "AC-0" else AttackSpec(scn, "S2D", start, count, 200, seed)
            r = run_through_relay(spec, UP, DOWN, timeout=15, bundle=generate_bundle())
            row = {"scenario": scn, "seed": seed, "start_frame": start, "count": count, **evaluate(scn, start, count, r)}
            runs.append(row)
            print(f"{scn:6} seed {seed:2}: injected {row['injected']} detected {row['detected']} "
                  f"safe {row['safe_handling']}", flush=True)
    summary = []
    for scn in args.scenarios:
        rs = [r for r in runs if r["scenario"] == scn]
        inj, det = sum(r["injected"] for r in rs), sum(r["detected"] for r in rs)
        lo, hi = wilson(det, inj) if inj else (None, None)
        summary.append({"scenario": scn, "runs": len(rs), "injected": inj, "detected": det,
                        "detection_rate": round(det / inj, 4) if inj else None,
                        "wilson95_low": None if lo is None else round(lo, 4),
                        "wilson95_high": None if hi is None else round(hi, 4),
                        "safe_runs": sum(r["safe_handling"] for r in rs),
                        "false_positives": sum(r.get("false_positives", 0) for r in rs) if scn == "AC-0" else None,
                        "frames_observed_ac0": len(rs) * (len(UP) // 640 + len(DOWN) // 640) if scn == "AC-0" else None,
                        "mean_elapsed_s": round(sum(r["elapsed_s"] for r in rs) / len(rs), 3)})
    write_csv(out / "runs.csv", runs, ["scenario", "seed", "start_frame", "count", "injected", "detected",
                                       "safe_handling", "auth_failures", "seq_rejects", "seq_gaps", "dest_link",
                                       "src_link", "false_positives", "elapsed_s"])
    write_csv(out / "summary.csv", summary)
    write_meta(out, experiment="detection_rates", seeds=args.seeds, count_per_run=args.count,
               audio_up_chunks=len(UP) // 640, audio_down_chunks=len(DOWN) // 640, direction="S2D",
               setting="two endpoints + keyless LabRelay in one process on 127.0.0.1; fresh key bundle per run")
    print(f"detection_rates -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

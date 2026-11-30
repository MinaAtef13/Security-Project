"""PM-8 method L3: acoustic mouth-to-ear latency from ONE independent recording (one clock).

Physical setup (docs/lab_procedure.md, run P6): an independent recorder (phone or a fourth device)
is placed between Laptop A's microphone and Laptop C's speaker. A sharp clap or click is made next
to A's microphone; the recorder hears it directly and, later, reproduced by C's speaker after
capture -> three-layer encryption -> Wi-Fi -> relay -> decryption -> playback. The delay between the
two onsets in the SAME recording is the mouth-to-ear latency (including audio-device buffering).
Repeat about 20 claps, at least 1.5 s apart.

  .venv\\Scripts\\python.exe tools\\experiments\\latency_acoustic.py --wav recording.wav --out results\\physical\\<run>\\latency_acoustic
  .venv\\Scripts\\python.exe tools\\experiments\\latency_acoustic.py --self-test      (synthetic check of the analysis)

Uncertainty: +/- one sample of the recording, onset-detection spread (reported as the SD over pairs)
and sound travel (~2.9 ms per metre; keep the recorder roughly equidistant from mic and speaker).
"""

from __future__ import annotations

import argparse
import json
import sys
import wave
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import write_csv, write_meta  # noqa: E402

from securevoice.perf.latency import acoustic_delays, find_onsets, uncertainty_note  # noqa: E402
from securevoice.perf.stats import summarize  # noqa: E402


def read_mono(path: Path) -> tuple[np.ndarray, int]:
    with wave.open(str(path), "rb") as w:
        rate, ch, width, n = w.getframerate(), w.getnchannels(), w.getsampwidth(), w.getnframes()
        raw = w.readframes(n)
    if width == 2:
        x = np.frombuffer(raw, dtype="<i2").astype(np.int32)
    elif width == 3:
        b = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3).astype(np.int32)
        x = (b[:, 0] | (b[:, 1] << 8) | (b[:, 2] << 16))
        x = np.where(x & 0x800000, x - 0x1000000, x)
    elif width == 4:
        x = np.frombuffer(raw, dtype="<i4").astype(np.int64)
    else:
        raise ValueError(f"unsupported sample width {width}")
    x = x.reshape(-1, ch)
    return np.abs(x).max(axis=1), rate   # loudest channel per frame


def analyze(samples: np.ndarray, rate: int, threshold: float, min_delay: float, max_delay: float) -> tuple[list, dict]:
    onsets = find_onsets(samples, rate, threshold_ratio=threshold)
    rows = acoustic_delays(onsets, min_delay, max_delay)
    s = summarize(r["delay_ms"] for r in rows) if rows else None
    return rows, {"onsets": len(onsets), "pairs": len(rows), "summary": s, "rate": rate,
                  "uncertainty": uncertainty_note("L3", rate)}


def self_test() -> int:
    rate, true_ms = 48000, 187.0
    rng = np.random.default_rng(3)
    x = rng.normal(0, 30, rate * 30)
    for k in range(12):
        t = int((1.0 + 2.0 * k) * rate)
        for start, amp in ((t, 20000), (t + int(true_ms / 1000 * rate), 9000)):
            n = int(0.01 * rate)
            x[start:start + n] += amp * np.exp(-np.arange(n) / (0.002 * rate)) * np.sign(rng.normal(size=n))
    rows, info = analyze(np.abs(x), rate, 0.3, 0.03, 1.0)
    err = info["summary"]["mean"] - true_ms
    print(f"self-test: {info['pairs']} pairs, mean {info['summary']['mean']:.3f} ms vs true {true_ms} ms "
          f"(error {err:.3f} ms)")
    return 0 if info["pairs"] == 12 and abs(err) < 1.0 else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wav")
    ap.add_argument("--out")
    ap.add_argument("--threshold", type=float, default=0.3, help="onset threshold as a fraction of peak above noise")
    ap.add_argument("--min-delay", type=float, default=0.03)
    ap.add_argument("--max-delay", type=float, default=1.5)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.wav or not args.out:
        ap.error("--wav and --out are required (or --self-test)")
    samples, rate = read_mono(Path(args.wav))
    rows, info = analyze(samples, rate, args.threshold, args.min_delay, args.max_delay)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "acoustic_pairs.csv", rows or [{"pair": None, "direct_s": None, "reproduced_s": None, "delay_ms": None}])
    (out / "acoustic_summary.json").write_text(json.dumps(info, indent=1), encoding="utf-8", newline="\n")
    write_meta(out, experiment="latency_acoustic", source_wav=Path(args.wav).name, threshold=args.threshold,
               min_delay_s=args.min_delay, max_delay_s=args.max_delay)
    print(json.dumps(info, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

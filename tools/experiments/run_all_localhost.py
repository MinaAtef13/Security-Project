"""Run the complete Phase 8 localhost measurement campaign into one results folder, then build the
tables and charts. Close other heavy programs first; keep the laptop on AC power.

  .venv\\Scripts\\python.exe tools\\experiments\\run_all_localhost.py [--quick]

Steps: bench_pipeline (PM-1..4) -> detection_rates (PM-7) -> latency_echo (PM-8, with method
validation) -> rehearsal_3proc (60 s, AC-0 AC-1 AC-3 AC-4 AC-5 AC-10) -> make_report.
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_pipeline  # noqa: E402
import detection_rates  # noqa: E402
import latency_echo  # noqa: E402
import make_report  # noqa: E402
import rehearsal_3proc  # noqa: E402
from _common import RESULTS  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quick", action="store_true", help="small sample sizes (smoke test only, not for reporting)")
    ap.add_argument("--run-id")
    args = ap.parse_args(argv)
    run_id = args.run_id or dt.datetime.now().strftime("%Y%m%d-%H%M%S") + ("-quick" if args.quick else "")
    q = args.quick
    steps = [
        ("bench_pipeline", lambda: bench_pipeline.main(["--run-id", run_id] + (["--frames", "300", "--runs", "2",
                                                                                 "--tcp-runs", "1"] if q else []))),
        ("detection_rates", lambda: detection_rates.main(["--run-id", run_id] + (["--seeds", "2"] if q else []))),
        ("latency", lambda: latency_echo.main(["run", "--run-id", run_id, "--seconds", "8" if q else "30"])),
        ("rehearsal_3proc", lambda: rehearsal_3proc.main(["--run-id", run_id, "--seconds", "10" if q else "60",
                                                          "--scenarios", "AC-0", "AC-1", "AC-3", "AC-4", "AC-5", "AC-10"])),
    ]
    for name, fn in steps:
        t0 = time.monotonic()
        print(f"=== {name} ===", flush=True)
        rc = fn()
        print(f"=== {name} done rc={rc} in {time.monotonic() - t0:.0f} s ===", flush=True)
        if rc:
            return rc
    out = ["--run", str(RESULTS / "localhost" / run_id)]
    if q:
        out += ["--out", str(RESULTS / "localhost" / run_id / "report_preview.md")]
    return make_report.main(out)


if __name__ == "__main__":
    sys.exit(main())

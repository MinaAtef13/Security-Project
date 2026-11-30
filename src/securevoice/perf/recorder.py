"""MetricsRecorder: once per interval, append one CSV row with process CPU/memory plus the
application counters returned by a stats callback (frames, gaps, underruns, auth failures ...).

Rates in a row are computed from the difference to the previous row, on this process's clock.
Columns are fixed by the first row; later keys that were not present are ignored.
"""

from __future__ import annotations

import csv
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from . import procstats


class MetricsRecorder:
    def __init__(self, path: str | Path, stats_fn: Callable[[], dict], interval: float = 1.0,
                 label: str = "") -> None:
        self.path = Path(path)
        self.stats_fn = stats_fn
        self.interval = interval
        self.label = label
        self.rows = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._fields: Optional[list[str]] = None

    def start(self) -> "MetricsRecorder":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "w", newline="", encoding="utf-8")
        self._thread = threading.Thread(target=self._run, name="sv-metrics", daemon=True)
        self._thread.start()
        return self

    def _row(self, t0: float, prev: procstats.ProcSample) -> tuple[dict, procstats.ProcSample]:
        cur = procstats.sample()
        one, machine = procstats.cpu_percent(prev, cur)
        row = {"t_s": round(cur.wall_s - t0, 3), "wall_unix": round(time.time(), 3), "label": self.label,
               "cpu_pct_one_core": round(one, 2), "cpu_pct_machine": round(machine, 2),
               "rss_mb": None if cur.rss_bytes is None else round(cur.rss_bytes / 2**20, 2),
               "peak_rss_mb": None if cur.peak_rss_bytes is None else round(cur.peak_rss_bytes / 2**20, 2)}
        try:
            row.update(self.stats_fn() or {})
        except Exception as exc:  # never let measurement break the call
            row["stats_error"] = type(exc).__name__
        return row, cur

    def _write(self, row: dict) -> None:
        if self._fields is None:
            self._fields = list(row)
            self._writer = csv.DictWriter(self._fh, fieldnames=self._fields, extrasaction="ignore")
            self._writer.writeheader()
        self._writer.writerow(row)
        self._fh.flush()
        self.rows += 1

    def _run(self) -> None:
        t0 = time.monotonic()
        prev = procstats.sample()
        while not self._stop.wait(self.interval):
            row, prev = self._row(t0, prev)
            self._write(row)
        row, prev = self._row(t0, prev)  # final row at stop
        self._write(row)

    def stop(self) -> None:
        if self._thread is None:
            return
        self._stop.set()
        self._thread.join(timeout=5)
        self._thread = None
        self._fh.close()

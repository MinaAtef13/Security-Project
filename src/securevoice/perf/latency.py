"""Latency analysis with one clock per measurement (never subtracting timestamps of two machines).

Method L1 - one-way, SAME machine only (localhost rehearsal):
    Source tx.csv and Destination rx.csv hold time.perf_counter_ns() stamps. On Windows this is
    QueryPerformanceCounter, a single system-wide monotonic counter, so stamps from two processes on
    the SAME computer are comparable. latency = t_rx(dest) - t_tx(src) per chunk (matched by content
    hash). Not valid across two laptops.
Method L2 - echo round trip, any topology (LAN):
    Source tx.csv/rx.csv (Source clock) + Destination dwell.csv (durations on the Destination clock).
    rtt = t_rx - t_tx (Source clock); net = rtt - dwell; one-way estimate = net / 2 assuming symmetric
    paths. Without that assumption the one-way value is only bounded: 0 < one_way < net.
Both measure application latency: from the chunk handed to the link to the chunk released by the link
(both directions' encryption/decryption, TCP, relay). Audio-device buffering (capture block, playback
prefill) is NOT included; method L3 (acoustic, latency_acoustic) includes it.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Optional

from .stats import summarize


def load_stamps(path: Path) -> list[tuple[int, int, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return [(int(r["chunk"]), int(r["t_ns"]), r["key"]) for r in csv.DictReader(fh)]


def load_dwell(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            out.setdefault(r["key"], int(r["dwell_ns"]))
    return out


def _first(stamps):
    d: dict[str, int] = {}
    for _, t, k in stamps:
        d.setdefault(k, t)
    return d


def oneway_same_machine(tx, rx) -> list[dict]:
    first_rx = _first(rx)
    rows = []
    for idx, t, k in tx:
        if k in first_rx:
            rows.append({"chunk": idx, "oneway_ms": (first_rx[k] - t) / 1e6})
    return rows


def echo_round_trips(tx, rx, dwell: dict[str, int]) -> list[dict]:
    first_rx = _first(rx)
    rows = []
    for idx, t, k in tx:
        if k not in first_rx:
            continue
        rtt = (first_rx[k] - t) / 1e6
        d = dwell.get(k)
        net = None if d is None else rtt - d / 1e6
        rows.append({"chunk": idx, "rtt_ms": round(rtt, 4), "dest_dwell_ms": None if d is None else round(d / 1e6, 4),
                     "net_rtt_ms": None if net is None else round(net, 4),
                     "oneway_est_ms": None if net is None else round(net / 2, 4)})
    return rows


def summary_rows(rows: list[dict], fields: list[str], sent: int, label: str) -> list[dict]:
    out = []
    for f in fields:
        vals = [r[f] for r in rows if r.get(f) is not None]
        if not vals:
            continue
        s = summarize(vals)
        out.append({"measure": label, "field": f, "chunks_sent": sent, "chunks_matched": len(vals),
                    **{k: round(v, 4) if isinstance(v, float) else v for k, v in s.items()}})
    return out


def find_onsets(samples, rate: int, threshold_ratio: float = 0.3, refractory_s: float = 0.05,
                noise_s: float = 0.2) -> list[float]:
    """Onset times (s) where |x| first exceeds threshold_ratio * (peak - noise) + noise after quiet.
    samples: sequence of ints (mono). Used by the acoustic method L3."""
    import numpy as np  # noqa: PLC0415
    x = np.abs(np.asarray(samples, dtype=np.float64))
    if x.size == 0:
        return []
    noise = float(np.percentile(x[: max(1, int(noise_s * rate))], 99)) if x.size > rate * noise_s else 0.0
    peak = float(x.max())
    thr = noise + threshold_ratio * (peak - noise)
    above = np.flatnonzero(x > thr)
    onsets, last = [], None
    for i in above:
        if last is None or i - last > refractory_s * rate:
            onsets.append(i / rate)
        last = i
    return onsets


def acoustic_delays(onsets: list[float], min_delay_s: float = 0.03, max_delay_s: float = 2.0) -> list[dict]:
    """Pair onsets as (direct, reproduced): each direct onset is followed by its reproduction."""
    rows, i = [], 0
    while i + 1 < len(onsets):
        d = onsets[i + 1] - onsets[i]
        if min_delay_s <= d <= max_delay_s:
            rows.append({"pair": len(rows) + 1, "direct_s": round(onsets[i], 5), "reproduced_s": round(onsets[i + 1], 5),
                         "delay_ms": round(d * 1000, 3)})
            i += 2
        else:
            i += 1
    return rows


def uncertainty_note(method: str, rate: Optional[int] = None) -> str:
    if method == "L1":
        return ("same-machine QueryPerformanceCounter stamps (~100 ns resolution); application latency only "
                "(excludes capture block and playback prefill)")
    if method == "L2":
        return ("one clock per laptop; one-way = net RTT / 2 assumes symmetric paths (hard bounds 0 .. net RTT); "
                "application latency only (excludes audio-device buffering)")
    return (f"single recorder clock; onset detection +/- {1000 / (rate or 16000):.3f} ms per sample plus detection "
            "spread (report the SD over pairs); sound travel ~2.9 ms per metre between mic/speaker and the recorder")

"""PF-01..PF-07: Phase 8 measurement support (statistics, process sampling, taps, recorder, build id)."""

import csv
import math
import statistics
import sys
import time

import pytest

from securevoice.audio import AudioFormat, MemorySource
from securevoice.audio import synthetic as syn
from securevoice.perf import procstats
from securevoice.perf.recorder import MetricsRecorder
from securevoice.perf.stats import percentile, summarize, t975, wilson
from securevoice.perf.taps import EchoBridge, TimestampTapSink, TimestampTapSource, chunk_key, match_round_trips
from securevoice.version import build_id, version_string

FMT = AudioFormat()


def test_pf01_percentiles_and_summary_match_reference_values():
    """PF-01 — Percentiles and summary statistics match hand-checked reference values

    Expected: percentile of 1..10 gives p50 = 5.5, p95 = 9.55, p0 = 1, p100 = 10; summary mean/sd equal the
    statistics module; the 95 % CI uses Student t (df = 9 -> 2.262); empty input raises"""
    v = list(range(1, 11))
    assert percentile(v, 50) == 5.5 and math.isclose(percentile(v, 95), 9.55) and percentile(v, 0) == 1
    assert percentile(v, 100) == 10
    s = summarize(v)
    assert s["n"] == 10 and s["mean"] == 5.5 and math.isclose(s["sd"], statistics.stdev(v))
    half = 2.262 * statistics.stdev(v) / math.sqrt(10)
    assert math.isclose(s["ci95_high"] - s["mean"], half) and t975(9) == 2.262 and t975(100) == pytest.approx(1.96, abs=1e-3)
    with pytest.raises(ValueError):
        summarize([])


def test_pf02_wilson_interval_reference_values():
    """PF-02 — Wilson 95 % interval for detection rates

    Expected: 0/10 -> (0, 0.278); 10/10 -> (0.722, 1); 30/60 -> (0.377, 0.623); invalid counts raise"""
    lo, hi = wilson(0, 10)
    assert lo == 0.0 and hi == pytest.approx(0.2775, abs=1e-3)
    lo, hi = wilson(10, 10)
    assert lo == pytest.approx(0.7225, abs=1e-3) and hi == 1.0
    lo, hi = wilson(30, 60)
    assert lo == pytest.approx(0.3773, abs=1e-3) and hi == pytest.approx(0.6227, abs=1e-3)
    with pytest.raises(ValueError):
        wilson(11, 10)


def test_pf03_process_cpu_and_memory_sampling():
    """PF-03 — Process CPU time and memory sampling (stdlib ctypes on Windows)

    Expected: a 0.3 s busy loop raises CPU time by >= 0.15 s and gives > 50 % of one core; on Windows the
    working set and peak working set are positive and peak >= current"""
    a = procstats.sample()
    t_end = time.perf_counter() + 0.3
    x = 0
    while time.perf_counter() < t_end:
        x += 1
    b = procstats.sample()
    one, machine = procstats.cpu_percent(a, b)
    assert b.cpu_s - a.cpu_s >= 0.15 and one > 50 and machine <= one
    if sys.platform == "win32":
        assert b.rss_bytes > 0 and b.peak_rss_bytes >= b.rss_bytes


def test_pf04_echo_bridge_preserves_order_and_measures_dwell():
    """PF-04 — Echo bridge returns chunks in order and records their dwell time

    Expected: 3 chunks come back unchanged and in order; each dwell >= 50 ms after a 50 ms wait; reading
    times out with None when empty; at_end becomes True after the idle period or close()"""
    br = EchoBridge(FMT, idle_end_s=0.2)
    chunks = [bytes([i]) * 640 for i in range(3)]
    for c in chunks:
        br.sink.write_chunk(c)
    time.sleep(0.05)
    assert [br.source.read_chunk(0.1) for _ in range(3)] == chunks
    assert all(d >= 50e6 for _, d in br.dwell) and len(br.dwell) == 3
    assert br.source.read_chunk(0.05) is None and not br.source.at_end
    time.sleep(0.25)
    assert br.source.at_end
    br2 = EchoBridge(FMT)
    br2.close()
    assert br2.source.at_end and br2.source.read_chunk(0.01) is None


def test_pf05_taps_and_round_trip_matching():
    """PF-05 — Timestamp taps and content-hash matching of echoed chunks

    Expected: every chunk of seeded noise is unique; the tap source records one entry per chunk; matching
    pairs each received chunk with its sent copy, RTT >= the injected 20 ms, a missing chunk is skipped and
    rtt_minus_dwell = rtt - dwell"""
    pcm = syn.white_noise(0.2, seed=8)
    src = TimestampTapSource(MemorySource(pcm, FMT))
    src.start()
    sent_chunks = []
    while (c := src.read_chunk(0.1)) is not None:
        sent_chunks.append(c)
    assert len(sent_chunks) == 10 and len({chunk_key(c) for c in sent_chunks}) == 10 and len(src.records) == 10
    time.sleep(0.02)
    sink = TimestampTapSink(FMT)
    for c in sent_chunks[:9]:  # chunk 9 "lost"
        sink.write_chunk(c)
    dwell = {chunk_key(sent_chunks[0]): 5_000_000}
    rows = match_round_trips(src.records, sink.records, dwell)
    assert len(rows) == 9 and all(r["rtt_ms"] >= 20 for r in rows)
    assert rows[0]["rtt_minus_dwell_ms"] == pytest.approx(rows[0]["rtt_ms"] - 5.0)
    assert rows[1]["dest_dwell_ms"] is None


def test_pf06_metrics_recorder_writes_rows(tmp_path):
    """PF-06 — Metrics recorder writes one CSV row per interval plus a final row

    Expected: at least 3 rows with CPU/memory columns and the callback's counters; a failing callback is
    recorded as stats_error instead of stopping the recorder"""
    n = {"i": 0}

    def stats():
        n["i"] += 1
        if n["i"] == 2:
            raise RuntimeError("boom")
        return {"frames_rx": n["i"] * 50}

    rec = MetricsRecorder(tmp_path / "m.csv", stats, interval=0.1, label="test").start()
    time.sleep(0.45)
    rec.stop()
    rows = list(csv.DictReader(open(tmp_path / "m.csv", encoding="utf-8")))
    assert len(rows) >= 3 and rec.rows == len(rows)
    assert {"t_s", "cpu_pct_one_core", "cpu_pct_machine", "rss_mb", "frames_rx", "label"} <= set(rows[0])
    assert rows[0]["frames_rx"] == "50" and rows[0]["label"] == "test"


def test_pf08_latency_analysis_one_way_echo_and_onsets():
    """PF-08 — Latency analysis: same-machine one-way, echo round trip and acoustic onset pairing

    Expected: synthetic stamps give one-way = 5 ms and net RTT = rtt - dwell with one-way estimate = net / 2;
    unmatched chunks are skipped; onsets of a synthetic click pair 150 ms apart are found at 1 ms precision
    and paired as one 150 ms delay"""
    import numpy as np
    from securevoice.perf import latency as lat
    tx = [(i, 1_000_000_000 + i * 20_000_000, f"k{i}") for i in range(5)]
    rx_dest = [(i, t + 5_000_000, k) for i, t, k in tx[:4]]
    one = lat.oneway_same_machine(tx, rx_dest)
    assert len(one) == 4 and all(r["oneway_ms"] == pytest.approx(5.0) for r in one)
    rx_src = [(i, t + 12_000_000, k) for i, t, k in tx]
    dwell = {k: 2_000_000 for _, _, k in tx}
    rows = lat.echo_round_trips(tx, rx_src, dwell)
    assert all(r["rtt_ms"] == 12.0 and r["net_rtt_ms"] == 10.0 and r["oneway_est_ms"] == 5.0 for r in rows)
    rate = 16000
    x = np.zeros(rate * 2)
    x[8000:8080] = 20000
    x[8000 + int(0.150 * rate):8000 + int(0.150 * rate) + 80] = 8000
    onsets = lat.find_onsets(np.abs(x), rate)
    pairs = lat.acoustic_delays(onsets)
    assert len(onsets) == 2 and len(pairs) == 1 and pairs[0]["delay_ms"] == pytest.approx(150.0, abs=1.0)


def test_pf09_benchmark_harness_codec_is_isolated():
    """PF-09 — The AES-only benchmark codec cannot be used by accident

    Expected: constructing it without benchmark_only=True raises PermissionError; no module outside
    securevoice/testing and tools/experiments imports securevoice.testing.aes_only"""
    import ast
    from pathlib import Path
    from securevoice.testing.aes_only import AesOnlyBenchCodec
    with pytest.raises(PermissionError):
        AesOnlyBenchCodec()
    assert AesOnlyBenchCodec(benchmark_only=True).encode(None, b"x") == b"x"
    root = Path(__file__).resolve().parents[3]
    offenders = []
    for base in (root / "src" / "securevoice", root / "tools"):
        for py in base.rglob("*.py"):
            rel = py.relative_to(root).parts
            if "testing" in rel or "experiments" in rel:
                continue
            for n in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
                if isinstance(n, ast.ImportFrom) and n.module and n.module.endswith("aes_only"):
                    offenders.append(str(py))
    assert offenders == []


def test_pf07_build_id_is_stable_content_hash():
    """PF-07 — Build identifier is a stable 12-hex-digit content hash of the package

    Expected: build_id() is 12 lowercase hex digits, identical on repeated calls, and version_string() is
    '<version>+<build_id>'"""
    b = build_id()
    assert len(b) == 12 and all(c in "0123456789abcdef" for c in b)
    build_id.cache_clear()
    assert build_id() == b and version_string().endswith("+" + b)

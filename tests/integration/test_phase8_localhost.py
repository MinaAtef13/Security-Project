"""IT-08/IT-09: Phase 8 localhost validation of the exact three-role topology and the latency method.

Both run three independent OS processes on 127.0.0.1 through the experiment scripts that produce the
reported localhost results, writing into a temporary results folder.
"""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "experiments"))


@pytest.fixture
def results_tmp(tmp_path, monkeypatch):
    import _common
    monkeypatch.setattr(_common, "RESULTS", tmp_path)
    return tmp_path


@pytest.mark.slow
def test_it08_three_roles_realtime_60s_both_directions(results_tmp):
    """IT-08 — Exact lab topology on one laptop: Destination, keyless relay, Source as 3 processes, real time, 60 s each way

    Expected: All three processes exit 0 and report the same build; 60 s of audio arrives byte-for-byte in BOTH
    directions with 0 auth failures, gaps, replay rejects and send drops; the relay saw 1 session, 0 rejected
    clients and 2612-byte frames; per-second metrics CSVs exist for all three roles (>= 55 rows each)"""
    import rehearsal_3proc
    assert rehearsal_3proc.main(["--scenarios", "AC-0", "--seconds", "60", "--run-id", "it08"]) == 0
    out = results_tmp / "localhost" / "it08" / "rehearsal_3proc" / "AC-0"
    s = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert s["exit_codes"] == {"source": 0, "destination": 0, "relay": 0}
    assert len(set(s["builds"].values())) == 1 and None not in s["builds"].values()
    assert s["s2d_byte_exact"] and s["d2s_byte_exact"] and s["s2d_received_s"] == 60.0
    for side in ("source", "destination"):
        assert s[side] == {"auth_failures": 0, "seq_gaps": 0, "seq_rejects": 0, "send_dropped": 0, "decode_errors": 0}
    assert s["relay_sessions"] == 1 and s["relay_rejected_clients"] == 0 and s["relay_wire_size"] == 2612
    for role in ("source", "destination", "relay"):
        lines = (out / f"{role}_metrics.csv").read_text(encoding="utf-8").splitlines()
        assert len(lines) - 1 >= 55, role
    assert not list(out.rglob("*.svkey")) and not list(out.rglob("*.wav"))   # no keys or audio kept


@pytest.mark.slow
def test_it09_echo_latency_method_detects_injected_delay(results_tmp):
    """IT-09 — Latency method validation: a known relay delay appears in the single-clock echo measurement

    Expected: L1 one-way and L2 echo runs complete (exit 0) with every chunk matched; with AC-5 injecting 300 ms
    on one S2D frame, the largest net round trip exceeds the median by 300 ms within -10..+40 ms"""
    import latency_echo
    assert latency_echo.main(["run", "--seconds", "8", "--delay-ms", "300", "--run-id", "it09"]) == 0
    out = results_tmp / "localhost" / "it09" / "latency"
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    notes = meta["settings"]["notes"]
    for k in ("L1", "L2", "validation"):
        assert set(notes[k]["exit_codes"].values()) == {0}, (k, notes[k])
    v = notes["validation"]
    assert -10 <= v["error_ms"] <= 40, v
    rows = (out / "summary.csv").read_text(encoding="utf-8").splitlines()
    assert any("oneway_ms" in r for r in rows) and any("net_rtt_ms" in r for r in rows)

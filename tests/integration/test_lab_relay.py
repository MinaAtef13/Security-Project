"""RL-01..RL-04 and AT-00..AT-10: keyless lab relay, scope controls and fault scenarios.

Receiver outcomes are asserted from ENDPOINT evidence (channel stats, received audio,
connection status); the relay only reports what it did and what it could see.
"""

import ast
import socket
from pathlib import Path

import pytest

import securevoice.lab as lab_pkg
from labutil import DOWN, UP, chunks_without, run_through_relay
from netutil import header_frame, prefixed, wait_until
from securevoice.lab.attacks import SCENARIOS, AttackSpec
from securevoice.lab.relay import LabRelay, RelayConfig, RelayScopeError
from securevoice.net import Listener

ROOT = Path(__file__).resolve().parents[2]


def test_rl01_passthrough_byte_exact_and_relay_sees_only_ciphertext(tmp_path):
    """RL-01 — Passive relay (AC-0) preserves audio byte-for-byte and sees only ciphertext

    Expected: Both directions byte-exact; 0 auth failures; wire frame 2612 B; entropy > 7.9 bit/B; no PCM in the relay capture"""
    r = run_through_relay(capture_dir=tmp_path)
    assert r.dest_finished and r.src_finished
    assert r.dest_data == UP and r.src_data == DOWN
    assert r.dest_stats.auth_failures == 0 and r.src_stats.auth_failures == 0
    obs = r.relay["observer"]
    assert obs["most_common_wire_size"] == 2612            # 4*640 + 16 tag + 32 header + 4 prefix
    assert obs["cipher_bytes"] >= 100_000 and obs["entropy_bits_per_byte"] > 7.9
    assert obs["public_handshake"]["HELLO"]["suite"] == "AFFINE25-PLAYFAIR5-AES256GCM/v1"  # metadata is visible
    capture = (tmp_path / "relay_frames.jsonl").read_text()
    assert UP[6400:6416].hex() not in capture             # no PCM in what the relay recorded
    assert "AUDIO" in capture and r.relay["sessions"] == 1


def test_rl02_non_securevoice_clients_never_reach_the_destination():
    """RL-02 — Relay drops clients whose first frame is not a SecureVoice HELLO

    Expected: 2 clients rejected; destination never contacted"""
    dest = Listener("127.0.0.1", 0)
    relay = LabRelay(RelayConfig("127.0.0.1", 0, "127.0.0.1", dest.port, hello_timeout=2)).start()
    try:
        for payload in (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", prefixed(header_frame(0, b"x"))):  # junk, then non-HELLO frame
            s = socket.create_connection(("127.0.0.1", relay.listen_port), timeout=5)
            s.sendall(payload)
            s.settimeout(5)
            try:
                assert s.recv(10) == b""                      # relay closed us
            except ConnectionResetError:
                pass
            s.close()
        assert wait_until(lambda: relay.rejected_clients == 2)
        assert dest.accept(timeout=1.0) is None               # destination never contacted
    finally:
        relay.stop()
        dest.close()


@pytest.mark.parametrize("kw,msg", [
    (dict(listen_host="0.0.0.0"), "0.0.0.0"),
    (dict(dest_host="8.8.8.8"), "not a loopback/private"),
    (dict(dest_host="localhost"), "explicit IPv4"),
    (dict(listen_host="1.1.1.1"), "not a loopback/private"),  # note: ipaddress treats TEST-NET ranges as private
])
def test_rl03_scope_controls(kw, msg):
    """RL-03 — Relay scope controls (explicit private IPv4 only)

    Expected: RelayScopeError for 0.0.0.0, public addresses and host names"""
    with pytest.raises(RelayScopeError, match=msg):
        RelayConfig(**kw)
    RelayConfig(listen_host="192.168.1.20", dest_host="192.168.1.30")  # private lab addresses are fine


def test_rl04_relay_has_no_access_to_keys():
    """RL-04 — Relay code cannot access endpoint keys

    Expected: Relay modules import no key/crypto code; CLI has no key-file option and imports neither the crypto
    nor the app (endpoint) packages; the perf package used for relay metrics imports no crypto either"""
    pkg = Path(lab_pkg.__file__).parent
    bad = []
    for py in pkg.glob("*.py"):
        for node in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module and ("crypto" in node.module or "app" in node.module.split(".")):
                bad.append(f"{py.name}: {node.module}")
            if isinstance(node, ast.Import):
                bad += [f"{py.name}: {a.name}" for a in node.names if "securevoice.crypto" in a.name]
    assert bad == []
    tool = (ROOT / "tools" / "lab_relay.py").read_text(encoding="utf-8")
    assert "key-file" not in tool and "svkey" not in tool.replace("refuses .svkey", "")
    tool_imports = [n.module for n in ast.walk(ast.parse(tool)) if isinstance(n, ast.ImportFrom) and n.module]
    assert not [m for m in tool_imports if m.startswith(("securevoice.crypto", "securevoice.app"))], tool_imports
    perf_pkg = Path(lab_pkg.__file__).parent.parent / "perf"   # the relay CLI's metrics recorder is keyless too
    for py in perf_pkg.glob("*.py"):
        mods = [n.module or "" for n in ast.walk(ast.parse(py.read_text(encoding="utf-8"))) if isinstance(n, ast.ImportFrom)]
        assert not [m for m in mods if "crypto" in m or m.split(".")[-1] == "app"], (py.name, mods)


def test_at00_attack_spec_validation():
    """AT-00 — Attack scenario catalogue and spec validation

    Expected: AC-0..AC-10 present; invalid specs raise ValueError"""
    assert set(SCENARIOS) >= {"AC-0", "AC-1", "AC-9", "AC-10"}
    for bad in (dict(scenario="AC-99"), dict(direction="X"), dict(start_index=0), dict(count=0), dict(delay_ms=-1)):
        with pytest.raises(ValueError):
            AttackSpec(**bad)


def spec(scenario, **kw):
    return AttackSpec(scenario=scenario, start_index=kw.pop("start_index", 10), count=kw.pop("count", 2), **kw)


def test_at01_bit_flip_rejected_before_decoding():
    """AT-01 — AC-1 bit flip is rejected by AES-GCM before decoding

    Expected: 2 auth failures, 2 gaps; destination audio = input without chunks 10, 11"""
    r = run_through_relay(spec("AC-1"))
    assert r.dest_finished and r.dest_stats.auth_failures == 2 and r.dest_stats.seq_gaps == 2
    assert r.dest_data == chunks_without(UP, {10, 11})
    assert any("flipped" in e["detail"] for e in r.relay["events"])


def test_at02_header_tamper_rejected():
    """AT-02 — AC-2 header tamper is rejected (header is AAD)

    Expected: 2 auth failures; audio without chunks 10, 11"""
    r = run_through_relay(spec("AC-2"))
    assert r.dest_stats.auth_failures == 2 and r.dest_data == chunks_without(UP, {10, 11})


def test_at03_replay_prevented():
    """AT-03 — AC-3 replayed frames are rejected

    Expected: 2 sequence rejects, 0 auth failures; audio byte-exact (each chunk once)"""
    r = run_through_relay(spec("AC-3"))
    assert r.dest_stats.seq_rejects == 2 and r.dest_stats.auth_failures == 0
    assert r.dest_data == UP                                   # each chunk released exactly once


def test_at04_drop_reported_as_gaps_not_auth_failures():
    """AT-04 — AC-4 dropped frames are reported as gaps

    Expected: 2 gaps, 0 auth failures; audio without chunks 10, 11"""
    r = run_through_relay(spec("AC-4"))
    assert r.dest_stats.seq_gaps == 2 and r.dest_stats.auth_failures == 0
    assert r.dest_data == chunks_without(UP, {10, 11})


@pytest.mark.timing
def test_at05_delay_increases_latency_without_loss():
    """AT-05 — AC-5 delay adds latency without loss

    Expected: Audio byte-exact; 0 auth failures; run at least 0.6 s slower than passthrough"""
    base = run_through_relay(spec("AC-0"))
    r = run_through_relay(spec("AC-5", delay_ms=400))
    assert r.dest_data == UP and r.dest_stats.auth_failures == 0
    assert r.elapsed >= base.elapsed + 0.6                     # 2 x 400 ms held at the relay


def test_at06_forged_frame_and_bye_rejected():
    """AT-06 — AC-6 forged frame and forged BYE are rejected

    Expected: 2 auth failures; forged BYE reason never accepted; audio byte-exact"""
    r = run_through_relay(spec("AC-6", count=1))
    assert r.dest_stats.auth_failures == 2                     # forged frame + forged BYE rejected
    assert r.dest_stats.bye_reason != "fake!"                 # only the genuine, authenticated BYE ("bye") is accepted
    assert r.dest_data == UP                                   # genuine frames still accepted after the forgery


def test_at07_handshake_tamper_stops_before_audio():
    """AT-07 — AC-7 handshake tamper stops the session before audio

    Expected: Both sides fail with 'key confirmation failed'; no audio released"""
    r = run_through_relay(spec("AC-7"))
    assert "key confirmation failed" in (r.dest_error or "") and "key confirmation failed" in (r.src_error or "")
    assert r.dest_data == b"" and r.src_data == b""


def test_at08_corrupt_length_prefix_stops_safely():
    """AT-08 — AC-8 corrupt length prefix stops the link safely

    Expected: Destination FAILED 'exceeds limit'; exactly the 9 chunks before the fault released"""
    r = run_through_relay(spec("AC-8", count=1))
    assert r.dest_conn["status"] == "failed" and "exceeds limit" in r.dest_conn["reason"]
    assert not r.dest_finished and r.dest_data == UP[:9 * 640]  # chunks before the fault, nothing after


def test_at08k_killed_link_detected_on_both_sides():
    """AT-08K — AC-8 kill: link cut mid-call is detected on both sides

    Expected: Both links closed/failed; destination audio is a prefix of the input (at most 9 chunks)"""
    r = run_through_relay(spec("AC-8K", count=1))
    assert not r.dest_finished and not r.src_finished
    assert r.dest_conn["status"] in ("closed", "failed") and r.src_conn["status"] in ("closed", "failed")
    # frames still queued at the relay are lost when it kills the links: a prefix of <= 9 chunks arrives
    assert len(r.dest_data) <= 9 * 640 and UP.startswith(r.dest_data)


def test_at09_flood_aborts_link_safely():
    """AT-09 — AC-9 forged-frame flood aborts the link

    Expected: More than 50 auth failures; link FAILED with 'too many authentication failures'"""
    r = run_through_relay(spec("AC-9", count=1))
    assert r.dest_stats.auth_failures > 50
    assert r.dest_conn["status"] == "failed" and "too many authentication failures" in r.dest_conn["reason"]


def test_at10_reorder_older_frame_rejected():
    """AT-10 — AC-10 reordering: the late older frame is rejected

    Expected: 1 sequence reject and 1 gap; audio without chunk 10"""
    r = run_through_relay(spec("AC-10", count=1))
    assert r.dest_stats.seq_rejects == 1 and r.dest_stats.seq_gaps == 1
    assert r.dest_data == chunks_without(UP, {10})

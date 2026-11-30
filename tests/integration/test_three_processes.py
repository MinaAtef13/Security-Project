"""IT-06/IT-07: three independent OS processes on localhost — Destination (net_demo listen),
keyless Lab relay (tools/lab_relay.py) and Source (net_demo connect). The relay process is never
given the key bundle; only the two endpoint processes receive --key-file."""

import json
import re
import subprocess
import sys
from pathlib import Path

from securevoice.audio import AudioFormat, load_wav, write_wav
from securevoice.audio import synthetic as syn
from securevoice.crypto.keys import generate_bundle, load_bundle, save_bundle

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "tools" / "net_demo.py"
RELAY = ROOT / "tools" / "lab_relay.py"
FMT = AudioFormat()
CHUNK = FMT.bytes_per_chunk
RELAY_SECONDS = "12"   # relay CLI runs for a fixed time, then prints its summary and exits 0


def py(*args):
    return [sys.executable, "-u", *map(str, args)]


def start_and_wait(cmd, marker, pattern):
    """Start a process, read stdout until a line containing marker; return (proc, lines, match)."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    lines = []
    while True:
        line = proc.stdout.readline()
        if not line:
            raise AssertionError(f"process exited before '{marker}':\n" + "".join(lines))
        lines.append(line)
        if marker in line:
            return proc, lines, re.search(pattern, line)


def run_three(tmp_path, relay_args=(), dest_extra=(), src_extra=()):
    key = tmp_path / "lab.svkey"
    save_bundle(key, generate_bundle())
    up, down = tmp_path / "up.wav", tmp_path / "down.wav"
    write_wav(up, syn.speech_like(3), FMT)
    write_wav(down, syn.chirp(300, 3400, 2), FMT)
    rx_d, rx_s = tmp_path / "rx_dest.wav", tmp_path / "rx_src.wav"
    common = ["--key-file", key, "--fast", "--timeout", "60"]
    procs = []
    try:
        dest, dest_lines, m = start_and_wait(
            py(DEMO, "listen", "--host", "127.0.0.1", "--port", "0", "--accept-timeout", "30", *common,
               "--source-wav", down, "--sink-wav", rx_d, *dest_extra), "LISTENING", r"127\.0\.0\.1:(\d+)")
        procs.append(dest)
        relay, relay_lines, m2 = start_and_wait(
            py(RELAY, "--listen", "127.0.0.1:0", "--dest", f"127.0.0.1:{m.group(1)}", "--duration", RELAY_SECONDS,
               *relay_args), "Listening on", r"Listening on 127\.0\.0\.1:(\d+)")
        procs.append(relay)
        src = subprocess.run(py(DEMO, "connect", "--host", "127.0.0.1", "--port", m2.group(1), *common,
                                "--source-wav", up, "--sink-wav", rx_s, *src_extra),
                             capture_output=True, text=True, timeout=90, cwd=ROOT)
        dest_out = "".join(dest_lines) + dest.communicate(timeout=60)[0]
        relay_out = "".join(relay_lines) + relay.communicate(timeout=60)[0]
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
    print("SOURCE:\n" + src.stdout + src.stderr + "\nDESTINATION:\n" + dest_out + "\nRELAY:\n" + relay_out)
    summary = json.loads(relay_out[relay_out.index("\n{") + 1:])
    return dict(key=load_bundle(key), up=up, down=down, rx_d=rx_d, rx_s=rx_s, src=src, src_out=src.stdout,
                dest_rc=dest.returncode, dest_out=dest_out, relay_rc=relay.returncode, relay_out=relay_out,
                summary=summary)


def stat(out, name):
    return [int(v) for v in re.findall(rf"\b{name}=(\d+)", out)]


def test_it06_three_processes_passive_relay_byte_exact(tmp_path):
    """IT-06 — Three OS processes (Destination, keyless Lab relay, Source): encrypted audio both ways byte-exact

    Expected: All three processes exit 0; both endpoints report HANDSHAKE OK with the three-layer mode,
    STREAMS COMPLETE and auth_failures=0; received WAVs equal the sent WAVs byte-for-byte; the relay summary
    shows AUDIO frames of 2612 bytes with entropy > 7.9 bit/byte and contains no key material"""
    r = run_three(tmp_path)
    assert r["src"].returncode == 0 and r["dest_rc"] == 0 and r["relay_rc"] == 0
    for out in (r["src_out"], r["dest_out"]):
        assert "HANDSHAKE OK" in out and "mode=AES-256-GCM + Affine25/Playfair5" in out
        assert "STREAMS COMPLETE" in out and stat(out, "auth_failures") == [0]
    assert load_wav(r["rx_d"], FMT, strict=True)[0] == load_wav(r["up"], FMT)[0]
    assert load_wav(r["rx_s"], FMT, strict=True)[0] == load_wav(r["down"], FMT)[0]
    s = r["summary"]
    assert s["by_type"]["AUDIO"] > 200 and s["most_common_wire_size"] == 2612
    assert s["entropy_bits_per_byte"] > 7.9
    assert "LAB RELAY" in r["relay_out"] and r["key"].master_key.hex() not in r["relay_out"].lower()


def test_it07_three_processes_active_relay_attack_detected(tmp_path):
    """IT-07 — Three OS processes with AC-1 (bit flip on 3 S2D audio frames) armed on the relay CLI

    Expected: All three processes exit 0; the Destination reports auth_failures=3 and seq_gaps=3 and its
    received audio equals the sent audio without chunks 10-12 (tampered frames never released); the Source
    reports auth_failures=0 and receives the D2S audio byte-exact; the relay reports the armed scenario"""
    r = run_three(tmp_path, relay_args=("--scenario", "AC-1", "--frame", "10", "--count", "3"))
    assert r["src"].returncode == 0 and r["dest_rc"] == 0 and r["relay_rc"] == 0
    assert stat(r["dest_out"], "auth_failures") == [3] and stat(r["dest_out"], "seq_gaps") == [3]
    assert stat(r["src_out"], "auth_failures") == [0]
    up = load_wav(r["up"], FMT)[0]
    expected = b"".join(up[i:i + CHUNK] for n, i in enumerate(range(0, len(up), CHUNK), start=1)
                        if n not in (10, 11, 12))
    assert load_wav(r["rx_d"], FMT, strict=True)[0] == expected
    assert load_wav(r["rx_s"], FMT, strict=True)[0] == load_wav(r["down"], FMT)[0]
    assert "armed AC-1" in r["relay_out"] and "flipped" in r["relay_out"]

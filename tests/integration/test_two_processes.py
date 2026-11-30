"""IT-03: two separate OS processes (tools/net_demo.py listen + connect) on localhost."""

import subprocess
import sys
from pathlib import Path

from securevoice.audio import AudioFormat, write_wav
from securevoice.audio import synthetic as syn

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "tools" / "net_demo.py"
FMT = AudioFormat()


def read_until_listening(proc) -> str:
    """Skip the BUILD line (and anything else) printed before LISTENING."""
    while True:
        line = proc.stdout.readline()
        if not line or line.startswith("LISTENING"):
            return line.strip()


def test_it03_two_processes_full_duplex_wav_byte_exact(tmp_path):
    """IT-03 — Two OS processes, plaintext test harness, full-duplex WAV byte-exact

    Expected: Both exit 0; LISTENING, HANDSHAKE OK, STREAMS COMPLETE, BYTE-EXACT PASS; insecure banner shown"""
    up, down = tmp_path / "up.wav", tmp_path / "down.wav"
    write_wav(up, syn.speech_like(8), FMT)
    write_wav(down, syn.chirp(300, 3400, 5), FMT)
    rx_dest, rx_src = tmp_path / "rx_dest.wav", tmp_path / "rx_src.wav"
    common = ["--insecure-plaintext-localhost", "--fast", "--timeout", "60"]
    listener = subprocess.Popen(
        [sys.executable, "-u", str(DEMO), "listen", "--host", "127.0.0.1", "--port", "0", *common,
         "--source-wav", str(down), "--sink-wav", str(rx_dest), "--expect-wav", str(up), "--accept-timeout", "30"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    try:
        first = read_until_listening(listener)
        assert first.startswith("LISTENING 127.0.0.1:"), first
        port = first.rsplit(":", 1)[1]
        client = subprocess.run(
            [sys.executable, "-u", str(DEMO), "connect", "--host", "127.0.0.1", "--port", port, *common,
             "--source-wav", str(up), "--sink-wav", str(rx_src), "--expect-wav", str(down)],
            capture_output=True, text=True, timeout=90, cwd=ROOT)
        server_out = first + "\n" + listener.communicate(timeout=60)[0]
    finally:
        if listener.poll() is None:
            listener.kill()
    print("CLIENT:\n" + client.stdout + "\nSERVER:\n" + server_out)
    assert client.returncode == 0 and listener.returncode == 0
    for out in (client.stdout, server_out):
        assert "HANDSHAKE OK" in out and "STREAMS COMPLETE" in out
        assert "BYTE-EXACT" in out and ": PASS" in out
        assert "INSECURE PLAINTEXT TEST MODE" in out


def run_pair(listen_args, connect_args, timeout=90):
    listener = subprocess.Popen([sys.executable, "-u", str(DEMO), "listen", "--host", "127.0.0.1", "--port", "0",
                                 "--accept-timeout", "30", *listen_args],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    try:
        first = read_until_listening(listener)
        assert first.startswith("LISTENING 127.0.0.1:"), first
        port = first.rsplit(":", 1)[1]
        client = subprocess.run([sys.executable, "-u", str(DEMO), "connect", "--host", "127.0.0.1", "--port", port,
                                 *connect_args], capture_output=True, text=True, timeout=timeout, cwd=ROOT)
        server_out = first + "\n" + listener.communicate(timeout=60)[0]
    finally:
        if listener.poll() is None:
            listener.kill()
    print("CLIENT:\n" + client.stdout + client.stderr + "\nSERVER:\n" + server_out)
    return client, listener.returncode, server_out


def test_it04_two_processes_encrypted_full_duplex_byte_exact(tmp_path):
    """IT-04 — Two OS processes, encrypted (Affine -> Playfair -> AES-GCM), full-duplex byte-exact

    Expected: Both exit 0; mode line shows all three layers; PASS; auth_failures=0; no INSECURE text"""
    from securevoice.crypto.keys import generate_bundle, save_bundle
    key = tmp_path / "lab.svkey"
    save_bundle(key, generate_bundle())
    up, down = tmp_path / "up.wav", tmp_path / "down.wav"
    write_wav(up, syn.speech_like(6), FMT)
    write_wav(down, syn.chirp(300, 3400, 4), FMT)
    common = ["--key-file", str(key), "--fast", "--timeout", "60"]
    client, server_rc, server_out = run_pair(
        [*common, "--source-wav", str(down), "--sink-wav", str(tmp_path / "rx_d.wav"), "--expect-wav", str(up)],
        [*common, "--source-wav", str(up), "--sink-wav", str(tmp_path / "rx_s.wav"), "--expect-wav", str(down)])
    assert client.returncode == 0 and server_rc == 0
    for out in (client.stdout, server_out):
        assert "mode=AES-256-GCM + Affine25/Playfair5" in out and "STREAMS COMPLETE" in out
        assert ": PASS" in out and "auth_failures=0" in out and "INSECURE" not in out


def test_it05_two_processes_different_key_bundles_fail_closed(tmp_path):
    """IT-05 — Two OS processes with different key bundles fail closed

    Expected: Both exit 1 with 'key confirmation failed'; no audio streamed"""
    from securevoice.crypto.keys import generate_bundle, save_bundle
    k1, k2 = tmp_path / "a.svkey", tmp_path / "b.svkey"
    save_bundle(k1, generate_bundle())
    save_bundle(k2, generate_bundle())
    fixture = tmp_path / "f.wav"
    write_wav(fixture, syn.sine_tone(440, 1), FMT)
    client, server_rc, server_out = run_pair(
        ["--key-file", str(k1), "--fast", "--source-wav", str(fixture)],
        ["--key-file", str(k2), "--fast", "--source-wav", str(fixture)])
    assert client.returncode == 1 and server_rc == 1
    for out in (client.stdout, server_out):
        assert "HANDSHAKE FAILED: key confirmation failed" in out and "STREAMS" not in out

"""IT-01/IT-02: audio <-> TCP integration on localhost with the INSECURE plaintext test harness."""

import threading
import time

import pytest
from netutil import channel_pair
from securevoice.app.voice_link import VoiceLink
from securevoice.audio import AudioFormat, MemorySink, MemorySource, WavFileSink, WavFileSource, load_wav, write_wav
from securevoice.audio import synthetic as syn
from securevoice.net import ParameterHandshake
from securevoice.testing.insecure_plaintext import InsecurePlaintextCodec

FMT = AudioFormat()
PARAMS = {"proto": 1, "rate": 16000, "channels": 1, "chunk_ms": 20, "codec": "insecure-plaintext"}


def handshake_both(dest, src):
    t = threading.Thread(target=ParameterHandshake(PARAMS).perform, args=(dest,))
    t.start()
    ParameterHandshake(PARAMS).perform(src)
    t.join(5)


def run_duplex(src_audio, dest_audio, src_sink, dest_sink, policy="block", timeout=30):
    dest, src = channel_pair(ping_interval=0.5)
    handshake_both(dest, src)
    codec = InsecurePlaintextCodec(allow_insecure_plaintext=True)
    a = VoiceLink(src, codec, src_audio, src_sink, send_policy=policy).start()
    b = VoiceLink(dest, codec, dest_audio, dest_sink, send_policy=policy).start()
    ok_a, ok_b = a.wait_finished(timeout), b.wait_finished(timeout)
    src.close()
    dest.close()
    a.close()
    b.close()
    return ok_a, ok_b, a, b, src, dest


def test_it01_full_duplex_synthetic_byte_exact():
    """IT-01 — Voice link over TCP (plaintext test harness, no encryption): synthetic audio both ways byte-exact

    Expected: Both directions byte-exact; EOS sent/received both ways; 0 decode errors, gaps and drops"""
    up, down = syn.speech_like(10), syn.chirp(300, 3400, 7)
    sink_src, sink_dest = MemorySink(FMT), MemorySink(FMT)
    ok_a, ok_b, a, b, src, dest = run_duplex(MemorySource(up, FMT), MemorySource(down, FMT), sink_src, sink_dest)
    assert ok_a and ok_b
    assert sink_dest.data == up and sink_src.data == down
    assert a.stats.eos_sent and a.stats.eos_received and b.stats.eos_sent and b.stats.eos_received
    assert a.stats.decode_errors == b.stats.decode_errors == 0
    assert src.stats.seq_gaps == dest.stats.seq_gaps == 0 and src.conn.stats.send_dropped == 0


def test_it02_wav_fixture_to_wav_byte_exact(tmp_path):
    """IT-02a — Voice link over TCP (plaintext test harness, no encryption): WAV fixture -> WAV byte-exact

    Expected: Output WAVs equal the input WAV and the seeded noise exactly"""
    fixture = tmp_path / "fixture.wav"
    write_wav(fixture, syn.multitone(seconds=5), FMT)
    out_dest, out_src = tmp_path / "rx_dest.wav", tmp_path / "rx_src.wav"
    ok_a, ok_b, *_ = run_duplex(WavFileSource(fixture, FMT), MemorySource(syn.white_noise(2, seed=4), FMT),
                                WavFileSink(out_src, FMT), WavFileSink(out_dest, FMT))
    assert ok_a and ok_b
    assert load_wav(out_dest, FMT, strict=True)[0] == load_wav(fixture, FMT)[0]
    assert load_wav(out_src, FMT, strict=True)[0] == syn.white_noise(2, seed=4)


@pytest.mark.timing
def test_it02_realtime_paced_stream_keeps_timing():
    """IT-02b — Voice link over TCP (plaintext test harness): real-time paced 2 s stream keeps timing

    Expected: Audio byte-exact; elapsed 1.8-6.0 s (paced, not instantaneous)"""
    pcm = syn.sine_tone(440, 2.0)
    sink = MemorySink(FMT)
    t0 = time.monotonic()
    ok_a, ok_b, a, *_ = run_duplex(MemorySource(pcm, FMT, realtime=True), None, None, sink, policy="drop_oldest")
    elapsed = time.monotonic() - t0
    assert ok_a and ok_b and sink.data == pcm
    assert 1.8 <= elapsed < 6.0  # paced like live audio, not instantaneous

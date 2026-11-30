"""AU-11..AU-14: WAV I/O, format conversion, synthetic fixtures, loopback and duplex."""

import time
import wave

import pytest

from securevoice.audio import (
    AudioFormat,
    AudioFormatError,
    AudioStateError,
    DuplexSession,
    MemorySink,
    MemorySource,
    MicrophoneSource,
    SpeakerSink,
    WavFileSink,
    WavFileSource,
    load_wav,
    pump,
    write_wav,
)
from securevoice.audio import synthetic as syn

FMT = AudioFormat()


def write_raw_wav(path, rate, channels, width, data):
    with wave.open(str(path), "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(width)
        w.setframerate(rate)
        w.writeframes(data)


def test_au11_wav_round_trip_byte_exact(tmp_path):
    """AU-11a — WAV write/read round trip is byte-exact

    Expected: Read data equals written PCM, not converted; header 16000 Hz/1 ch/16-bit/16000 frames; overwrite refused without flag"""
    pcm = syn.chirp(300, 3400, 1.0)
    path = tmp_path / "chirp.wav"
    write_wav(path, pcm, FMT)
    data, info, converted = load_wav(path, FMT, strict=True)
    assert data == pcm and not converted
    assert (info.sample_rate, info.channels, info.sample_width, info.frames) == (16000, 1, 2, 16000)
    with pytest.raises(FileExistsError):
        write_wav(path, pcm, FMT)


def test_au11_wav_conversion_and_strict_mode(tmp_path):
    """AU-11b — WAV format conversion and strict mode

    Expected: Stereo 16-bit file downmixed to mono; strict mode rejects non-native files; 8-bit file widened; invalid file raises"""
    stereo44 = tmp_path / "s44.wav"
    write_raw_wav(stereo44, 44100, 2, 2, b"\x10\x00\x30\x00" * 44100)  # 1 s, L=16 R=48
    data, info, converted = load_wav(stereo44, FMT)
    assert converted and info.channels == 2 and len(data) == 32000
    assert set(data[i] for i in range(0, 200, 2)) == {32}  # downmixed (16+48)/2
    with pytest.raises(AudioFormatError, match="strict"):
        load_wav(stereo44, FMT, strict=True)
    u8 = tmp_path / "u8.wav"
    write_raw_wav(u8, 16000, 1, 1, bytes([128, 192]) * 8000)
    data8, _, _ = load_wav(u8, FMT)
    assert data8[:4] == b"\x00\x00\x00\x40"
    bogus = tmp_path / "not.wav"
    bogus.write_bytes(b"this is not a wav")
    with pytest.raises(AudioFormatError):
        load_wav(bogus, FMT)


def test_au12_synthetic_fixtures_are_deterministic():
    """AU-12 — Synthetic audio fixtures are deterministic

    Expected: Same seed gives identical noise; tone/speech/silence have the exact expected lengths"""
    assert syn.white_noise(0.1, seed=3) == syn.white_noise(0.1, seed=3)
    assert len(syn.sine_tone(440, 0.5)) == 16000
    assert len(syn.speech_like(10)) == 10 * 32000
    assert syn.silence(0.02) == bytes(640)


def test_au13_memory_and_wav_loopback_byte_exact(tmp_path):
    """AU-13a — Memory and WAV source->sink pump is byte-exact

    Expected: All bytes moved, source at end, written WAV equals input; misuse raises AudioStateError"""
    pcm = syn.speech_like(3)
    src = MemorySource(pcm, FMT)
    with pytest.raises(AudioStateError):
        src.read_chunk()
    out = tmp_path / "loop.wav"
    with src, WavFileSink(out, FMT) as sink:
        src.start()
        sink.start()
        moved = pump(src, sink)
    assert moved == len(pcm) and src.at_end
    assert load_wav(out, FMT, strict=True)[0] == pcm
    with pytest.raises(AudioStateError):
        sink.write_chunk(bytes(640))


@pytest.mark.timing
def test_au13_realtime_pacing_and_max_seconds():
    """AU-13b — Real-time paced source honours max_seconds

    Expected: Exactly 0.3 s of audio moved, taking 0.2-1.0 s wall time (paced, not instantaneous)"""
    src = MemorySource(syn.sine_tone(440, 1.0), FMT, realtime=True)
    sink = MemorySink(FMT)
    src.start()
    sink.start()
    t0 = time.monotonic()
    moved = pump(src, sink, max_seconds=0.3)
    elapsed = time.monotonic() - t0
    assert moved == int(0.3 * 32000)
    assert 0.2 <= elapsed < 1.0  # paced like a live source, not instantaneous


def test_au13_speaker_fed_by_pump_plays_source_in_order(backend):
    """AU-13c — Pump into a speaker plays the source in order

    Expected: Played bytes equal the source; underruns = 0"""
    pcm = syn.multitone(seconds=0.2)  # 10 chunks
    spk = SpeakerSink(FMT, backend=backend, prefill_chunks=0, max_buffer_chunks=20)
    spk.start()
    src = MemorySource(pcm, FMT)
    src.start()
    pump(src, spk)
    s = backend.streams[0]
    played = b"".join(s.pull(640) for _ in range(10))
    assert played == pcm and spk.stats.underruns == 0


def test_au14_duplex_records_and_plays_simultaneously(backend, tmp_path):
    """AU-14 — Duplex session records and plays at the same time

    Expected: Recorded and played data exact; byte counters correct; no errors; all streams closed; wait() returns True"""
    fixture = syn.chirp(300, 3400, 0.4)
    mic = MicrophoneSource(FMT, backend=backend, queue_chunks=40)
    spk = SpeakerSink(FMT, backend=backend, prefill_chunks=0, max_buffer_chunks=40)
    rec = MemorySink(FMT)
    session = DuplexSession(mic, rec, MemorySource(fixture, FMT), spk, max_seconds=0.4)
    with session:
        session.start()
        mic_stream = next(st for st in backend.streams if st.kind == "input")
        for _ in range(20):  # 20 x 20 ms of "captured" audio
            mic_stream.feed(b"\x09\x00" * 320)
        assert session.wait(timeout=3)
        out_stream = next(st for st in backend.streams if st.kind == "output")
        played = b"".join(out_stream.pull(640) for _ in range(20))
    assert rec.data == b"\x09\x00" * 320 * 20 and session.bytes_recorded == 12800
    assert played == fixture and session.bytes_played == len(fixture)
    assert not session.errors
    assert all(st.closed for st in backend.streams)

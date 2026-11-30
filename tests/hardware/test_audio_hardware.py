"""HW-01..HW-03: smoke tests against the real default audio devices.

Skipped by default. Run explicitly:  python -m pytest -m hardware -v
HW-01 opens the microphone for ~1 s; the audio stays in memory and is discarded.
HW-02 plays a quiet 440 Hz tone for ~1 s.
"""

import pytest

from securevoice.audio import AudioFormat, MemorySource, MicrophoneSource, SpeakerSink, pump, select_stream_settings
from securevoice.audio import synthetic as syn

pytestmark = pytest.mark.hardware
FMT = AudioFormat()


def test_hw03_default_devices_accept_16k_mono():
    """HW-03 — Default devices accept 16 kHz mono int16

    Expected: Input and output stream settings resolve without error"""
    print("input :", select_stream_settings(FMT, "input"))
    print("output:", select_stream_settings(FMT, "output"))


def test_hw01_microphone_captures_one_second():
    """HW-01 — Real microphone captures 1 s of audio

    Expected: Only 640-byte chunks; 0 callback errors; audio within 2 s"""
    with MicrophoneSource(FMT) as mic:
        mic.start()
        chunks = []
        while len(chunks) < 50:
            c = mic.read_chunk(timeout=2.0)
            assert c is not None, f"no audio within 2 s ({mic.stats.snapshot()})"
            chunks.append(len(c))
        stats = mic.stats.snapshot()
    print("mic:", mic.settings, stats)
    assert set(chunks) == {FMT.bytes_per_chunk}
    assert stats["callback_errors"] == 0


def test_hw02_speaker_plays_quiet_tone():
    """HW-02 — Real speaker plays a quiet tone

    Expected: 0 callback errors; at least 40 chunks; drain completes"""
    src = MemorySource(syn.sine_tone(440, 1.0, amplitude=0.05), FMT, realtime=True)
    with src, SpeakerSink(FMT) as spk:
        spk.start()
        src.start()
        pump(src, spk)
        assert spk.drain(timeout=3)
        stats = spk.stats.snapshot()
    print("speaker:", spk.settings, stats)
    assert stats["callback_errors"] == 0 and stats["chunks"] >= 40

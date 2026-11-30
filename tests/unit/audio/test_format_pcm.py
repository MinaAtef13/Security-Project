"""AU-01..AU-04: audio format arithmetic and PCM sample/byte conversion."""

import numpy as np
import pytest

from securevoice.audio import AudioFormat, AudioFormatError
from securevoice.audio.pcm import (
    SILENCE_DBFS,
    bytes_to_samples,
    convert_channels,
    float_to_int16,
    int16_to_float,
    peak_dbfs,
    resample_linear,
    rms_dbfs,
    samples_to_bytes,
    widen_to_int16,
)


def test_au01_default_format_sizes():
    """AU-01a — Default audio format: 16 kHz mono int16, 20 ms chunks

    Expected: 320 frames = 640 bytes per chunk; 32000 B/s = 256 kbit/s; stereo 48 kHz sizes also correct"""
    f = AudioFormat()
    assert (f.sample_rate, f.channels, f.chunk_ms) == (16000, 1, 20)
    assert f.frames_per_chunk == 320 and f.bytes_per_chunk == 640
    assert f.bytes_per_second == 32000 and f.pcm_kbps == 256.0
    assert f.duration_of(32000) == 1.0
    s = AudioFormat(48000, 2, 10)
    assert s.bytes_per_frame == 4 and s.bytes_per_chunk == 1920


@pytest.mark.parametrize("kw", [
    {"sample_rate": 12345}, {"channels": 3}, {"channels": 0}, {"chunk_ms": 5},
    {"chunk_ms": 200}, {"sample_rate": 11025, "chunk_ms": 20}, {"sample_rate": 16000.0},
])
def test_au01_invalid_formats_rejected(kw):
    """AU-01b — Invalid audio formats are rejected

    Expected: AudioFormatError for each bad rate / channel count / chunk length / non-integer rate"""
    with pytest.raises(AudioFormatError):
        AudioFormat(**kw)


def test_au02_int16_little_endian_round_trip():
    """AU-02a — PCM int16 <-> bytes conversion is little-endian and lossless

    Expected: Exact expected byte string; bytes -> samples gives the original array; stereo reshapes to (3, 2)"""
    samples = np.array([[0], [1], [-1], [32767], [-32768], [256]], dtype=np.int16)
    data = samples_to_bytes(samples)
    assert data == b"\x00\x00\x01\x00\xff\xff\xff\x7f\x00\x80\x00\x01"  # explicit little-endian
    assert np.array_equal(bytes_to_samples(data, 1), samples)
    stereo = bytes_to_samples(data, 2)
    assert stereo.shape == (3, 2) and stereo[1, 1] == 32767


def test_au02_conversion_errors():
    """AU-02b — PCM conversion rejects odd lengths, wrong dtypes and channel mismatch

    Expected: AudioFormatError in each of the 3 cases"""
    with pytest.raises(AudioFormatError):
        bytes_to_samples(b"\x00\x01\x02", 1)  # odd length
    with pytest.raises(AudioFormatError):
        bytes_to_samples(b"\x00\x01\x02\x03\x04\x05", 2)  # not whole stereo frames
    with pytest.raises(AudioFormatError):
        samples_to_bytes(np.zeros(4, dtype=np.float32))


def test_au03_float_clipping_and_widths():
    """AU-03 — Float clipping and 8/24/32-bit to 16-bit widening

    Expected: Float values clip to +/-32767; 8-bit, 24-bit and 32-bit samples widen to the expected int16 bytes; bad width raises"""
    out = float_to_int16(np.array([0.0, 1.0, -1.0, 1.5, -2.0, 0.5]))
    assert out.tolist() == [0, 32767, -32767, 32767, -32767, 16384]
    assert np.allclose(int16_to_float(np.array([16384], dtype=np.int16)), 0.5)
    assert widen_to_int16(bytes([128, 255, 0]), 1) == samples_to_bytes(np.array([0, 32512, -32768], dtype=np.int16))
    assert widen_to_int16(b"\x00\x34\x12", 3) == b"\x34\x12"  # 24-bit keeps top 16 bits
    assert widen_to_int16((0x12340000).to_bytes(4, "little"), 4) == b"\x34\x12"
    with pytest.raises(AudioFormatError):
        widen_to_int16(b"\x00" * 5, 5)


def test_au04_channels_resample_levels():
    """AU-04 — Channel mixing, resampling lengths and dBFS level meters

    Expected: Stereo->mono averages, mono->stereo duplicates; resampled lengths 300 and 160; silence = SILENCE_DBFS; full scale ~0 dBFS; half RMS ~-6.02 dB"""
    stereo = np.array([[100, 300], [-100, -300]], dtype=np.int16)
    assert convert_channels(stereo, 1).ravel().tolist() == [200, -200]
    assert convert_channels(np.array([[7]], dtype=np.int16), 2).tolist() == [[7, 7]]
    up = resample_linear(np.arange(0, 1000, 10, dtype=np.int16).reshape(-1, 1), 16000, 48000)
    assert len(up) == 300
    down = resample_linear(np.zeros((441, 1), dtype=np.int16), 44100, 16000)
    assert len(down) == 160
    assert peak_dbfs(bytes(640)) == SILENCE_DBFS == rms_dbfs(bytes(640))
    full = samples_to_bytes(np.array([32767, -32768], dtype=np.int16))
    assert abs(peak_dbfs(full) - 0.0) < 0.01
    half = samples_to_bytes(np.array([16384, -16384], dtype=np.int16))
    assert abs(rms_dbfs(half) - (-6.02)) < 0.05

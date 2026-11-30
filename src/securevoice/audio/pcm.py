"""PCM sample/byte conversion and simple signal utilities (numpy based).

All byte strings are signed 16-bit little-endian, interleaved by channel.
Sample arrays have shape (frames, channels) and dtype int16.
"""

from __future__ import annotations

import numpy as np

from .errors import AudioFormatError

_LE_INT16 = np.dtype("<i2")
SILENCE_DBFS = -120.0  # floor used instead of -inf for digital silence


def bytes_to_samples(data: bytes | bytearray | memoryview, channels: int = 1) -> np.ndarray:
    if channels < 1:
        raise AudioFormatError("channels must be >= 1")
    if len(data) % (2 * channels):
        raise AudioFormatError(f"{len(data)} bytes is not a whole number of {channels}-channel int16 frames")
    return np.frombuffer(bytes(data), dtype=_LE_INT16).astype(np.int16).reshape(-1, channels)


def samples_to_bytes(samples: np.ndarray) -> bytes:
    arr = np.asarray(samples)
    if arr.dtype != np.int16:
        raise AudioFormatError(f"samples must be int16, got {arr.dtype}")
    return np.ascontiguousarray(arr, dtype=_LE_INT16).tobytes()


def float_to_int16(x: np.ndarray) -> np.ndarray:
    """Map floats in [-1, 1] to int16 with clipping (values outside are clamped)."""
    return np.round(np.clip(np.asarray(x, dtype=np.float64), -1.0, 1.0) * 32767).astype(np.int16)


def int16_to_float(samples: np.ndarray) -> np.ndarray:
    return np.asarray(samples, dtype=np.float32) / 32768.0


def widen_to_int16(data: bytes, sample_width: int) -> bytes:
    """Convert 8/16/24/32-bit integer PCM (WAV conventions) to int16 bytes."""
    if sample_width == 2:
        return bytes(data)
    if sample_width == 1:  # WAV 8-bit PCM is unsigned
        u8 = np.frombuffer(data, dtype=np.uint8).astype(np.int16)
        return samples_to_bytes(((u8 - 128) << 8).astype(np.int16))
    if sample_width == 3:
        if len(data) % 3:
            raise AudioFormatError("24-bit data length is not a multiple of 3")
        b = np.frombuffer(data, dtype=np.uint8).reshape(-1, 3)
        return np.ascontiguousarray(b[:, 1:3]).tobytes()  # keep the top 16 bits
    if sample_width == 4:
        if len(data) % 4:
            raise AudioFormatError("32-bit data length is not a multiple of 4")
        return samples_to_bytes((np.frombuffer(data, dtype="<i4") >> 16).astype(np.int16))
    raise AudioFormatError(f"unsupported sample width {sample_width} bytes")


def convert_channels(samples: np.ndarray, out_channels: int) -> np.ndarray:
    in_channels = samples.shape[1]
    if in_channels == out_channels:
        return samples
    mono = samples.astype(np.int32).sum(axis=1) // in_channels
    mono = mono.astype(np.int16).reshape(-1, 1)
    return mono if out_channels == 1 else np.repeat(mono, out_channels, axis=1)


def resample_linear(samples: np.ndarray, src_rate: int, dst_rate: int) -> np.ndarray:
    """Linear-interpolation resampler. Adequate for speech fixtures, not hi-fi."""
    if src_rate == dst_rate or len(samples) == 0:
        return samples
    n_in = len(samples)
    n_out = max(1, int(round(n_in * dst_rate / src_rate)))
    x_new = np.arange(n_out) * (src_rate / dst_rate)
    x_old = np.arange(n_in)
    out = np.empty((n_out, samples.shape[1]), dtype=np.int16)
    for ch in range(samples.shape[1]):
        col = np.interp(x_new, x_old, samples[:, ch].astype(np.float64))
        out[:, ch] = np.clip(np.round(col), -32768, 32767).astype(np.int16)
    return out


def peak_dbfs(data: bytes | bytearray | memoryview) -> float:
    if len(data) < 2:
        return SILENCE_DBFS
    s = np.frombuffer(bytes(data)[: len(data) // 2 * 2], dtype=_LE_INT16).astype(np.int32)
    peak = int(np.abs(s).max())
    return SILENCE_DBFS if peak == 0 else max(SILENCE_DBFS, 20 * float(np.log10(peak / 32768)))


def rms_dbfs(data: bytes | bytearray | memoryview) -> float:
    if len(data) < 2:
        return SILENCE_DBFS
    s = np.frombuffer(bytes(data)[: len(data) // 2 * 2], dtype=_LE_INT16).astype(np.float64)
    rms = float(np.sqrt(np.mean(s * s)))
    return SILENCE_DBFS if rms == 0 else max(SILENCE_DBFS, 20 * float(np.log10(rms / 32768)))


def silence(nbytes: int) -> bytes:
    return bytes(nbytes)

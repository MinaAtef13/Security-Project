"""Deterministic synthetic 16-bit little-endian mono PCM for tests, demos and benchmarks."""

from __future__ import annotations

import math
import random
import sys
from array import array
from typing import Iterable, Iterator

SAMPLE_RATE = 16_000
SAMPLE_WIDTH = 2  # int16


def _to_bytes(samples: array) -> bytes:
    if sys.byteorder != "little":
        samples.byteswap()
    return samples.tobytes()


def _gen(n: int, f) -> bytes:
    return _to_bytes(array("h", (max(-32768, min(32767, int(round(f(i))))) for i in range(n))))


def sine_tone(freq: float = 440.0, seconds: float = 1.0, rate: int = SAMPLE_RATE, amplitude: float = 0.5) -> bytes:
    peak = 32767 * amplitude
    return _gen(int(seconds * rate), lambda i: peak * math.sin(2 * math.pi * freq * i / rate))


def multitone(freqs: Iterable[float] = (300.0, 800.0, 2000.0), seconds: float = 1.0, rate: int = SAMPLE_RATE,
              amplitude: float = 0.5) -> bytes:
    fs = list(freqs)
    peak = 32767 * amplitude / max(1, len(fs))
    return _gen(int(seconds * rate), lambda i: peak * sum(math.sin(2 * math.pi * f * i / rate) for f in fs))


def chirp(f0: float = 300.0, f1: float = 3400.0, seconds: float = 1.0, rate: int = SAMPLE_RATE,
          amplitude: float = 0.5) -> bytes:
    """Linear frequency sweep f0 -> f1 (covers the speech band)."""
    peak = 32767 * amplitude
    k = (f1 - f0) / seconds
    return _gen(int(seconds * rate), lambda i: peak * math.sin(2 * math.pi * (f0 * (i / rate) + 0.5 * k * (i / rate) ** 2)))


def silence(seconds: float = 1.0, rate: int = SAMPLE_RATE) -> bytes:
    return bytes(int(seconds * rate) * SAMPLE_WIDTH)


def white_noise(seconds: float = 1.0, rate: int = SAMPLE_RATE, amplitude: float = 0.5, seed: int = 0) -> bytes:
    rng = random.Random(seed)
    peak = int(32767 * amplitude)
    return _to_bytes(array("h", (rng.randint(-peak, peak) for _ in range(int(seconds * rate)))))


def speech_like(seconds: float = 60.0, rate: int = SAMPLE_RATE, seed: int = 1) -> bytes:
    """Alternating 'talk spurts' (amplitude-modulated multitone) and pauses.

    Not speech; a deterministic stand-in for ~1-minute voice-message tests.
    """
    rng = random.Random(seed)
    parts, total = [], 0.0
    while total < seconds:
        talk = min(rng.uniform(0.8, 2.5), seconds - total)
        base = rng.choice((120.0, 180.0, 220.0))
        parts.append(multitone((base, 2 * base, 3 * base, 5 * base), talk, rate, amplitude=0.4))
        total += talk
        if total >= seconds:
            break
        pause = min(rng.uniform(0.2, 0.8), seconds - total)
        parts.append(silence(pause, rate))
        total += pause
    target = int(seconds * rate) * SAMPLE_WIDTH  # exact length despite per-part rounding
    return (b"".join(parts) + bytes(target))[:target]


def frames(pcm: bytes, frame_bytes: int) -> Iterator[bytes]:
    for i in range(0, len(pcm), frame_bytes):
        yield pcm[i:i + frame_bytes]

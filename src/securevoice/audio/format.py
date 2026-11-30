"""Audio format description: signed 16-bit little-endian PCM, interleaved."""

from __future__ import annotations

from dataclasses import dataclass, replace

from .errors import AudioFormatError

SAMPLE_WIDTH = 2  # bytes per sample (int16); the only width used on the wire
SUPPORTED_RATES = (8000, 11025, 16000, 22050, 24000, 32000, 44100, 48000)
MIN_CHUNK_MS, MAX_CHUNK_MS = 10, 100


@dataclass(frozen=True)
class AudioFormat:
    sample_rate: int = 16_000
    channels: int = 1
    chunk_ms: int = 20

    def __post_init__(self) -> None:
        for name in ("sample_rate", "channels", "chunk_ms"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise AudioFormatError(f"{name} must be int")
        if self.sample_rate not in SUPPORTED_RATES:
            raise AudioFormatError(f"sample_rate {self.sample_rate} not in {SUPPORTED_RATES}")
        if self.channels not in (1, 2):
            raise AudioFormatError("channels must be 1 or 2")
        if not MIN_CHUNK_MS <= self.chunk_ms <= MAX_CHUNK_MS:
            raise AudioFormatError(f"chunk_ms must be in {MIN_CHUNK_MS}..{MAX_CHUNK_MS}")
        if (self.sample_rate * self.chunk_ms) % 1000:
            raise AudioFormatError(
                f"{self.chunk_ms} ms at {self.sample_rate} Hz is not a whole number of frames"
            )

    @property
    def sample_width(self) -> int:
        return SAMPLE_WIDTH

    @property
    def bytes_per_frame(self) -> int:
        return SAMPLE_WIDTH * self.channels

    @property
    def frames_per_chunk(self) -> int:
        return self.sample_rate * self.chunk_ms // 1000

    @property
    def bytes_per_chunk(self) -> int:
        return self.frames_per_chunk * self.bytes_per_frame

    @property
    def bytes_per_second(self) -> int:
        return self.sample_rate * self.bytes_per_frame

    @property
    def pcm_kbps(self) -> float:
        return self.bytes_per_second * 8 / 1000

    def duration_of(self, nbytes: int) -> float:
        """Seconds of audio contained in nbytes of PCM."""
        return nbytes / self.bytes_per_second

    def with_(self, **changes) -> "AudioFormat":
        return replace(self, **changes)

    def __str__(self) -> str:
        return f"{self.sample_rate} Hz, {self.channels} ch, int16, {self.chunk_ms} ms chunks"


DEFAULT_FORMAT = AudioFormat()

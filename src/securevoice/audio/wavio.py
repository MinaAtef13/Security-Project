"""WAV file input/output (stdlib `wave`, integer PCM only).

Reading converts other WAV formats to the target AudioFormat unless
strict=True: 8/24/32-bit -> 16-bit, channel up/down-mix, and linear
resampling. Writing always produces 16-bit PCM in the given format.
"""

from __future__ import annotations

import os
import wave
from dataclasses import dataclass
from pathlib import Path

from .base import AudioStats, StreamState
from .errors import AudioFormatError, AudioStateError
from .format import DEFAULT_FORMAT, AudioFormat
from .pcm import bytes_to_samples, convert_channels, resample_linear, samples_to_bytes, widen_to_int16
from .sources import MemorySource


@dataclass(frozen=True)
class WavInfo:
    sample_rate: int
    channels: int
    sample_width: int
    frames: int

    @property
    def duration_s(self) -> float:
        return self.frames / self.sample_rate if self.sample_rate else 0.0


def read_wav(path: str | os.PathLike) -> tuple[WavInfo, bytes]:
    try:
        with wave.open(str(path), "rb") as w:
            info = WavInfo(w.getframerate(), w.getnchannels(), w.getsampwidth(), w.getnframes())
            data = w.readframes(info.frames)
    except FileNotFoundError:
        raise
    except (wave.Error, EOFError) as exc:
        raise AudioFormatError(f"{path}: not a readable integer-PCM WAV file ({exc})") from exc
    return info, data


def matches(info: WavInfo, fmt: AudioFormat) -> bool:
    return (info.sample_rate, info.channels, info.sample_width) == (fmt.sample_rate, fmt.channels, fmt.sample_width)


def convert_to_format(data: bytes, info: WavInfo, fmt: AudioFormat) -> bytes:
    pcm16 = widen_to_int16(data, info.sample_width)
    samples = bytes_to_samples(pcm16, info.channels)
    samples = convert_channels(samples, fmt.channels)
    samples = resample_linear(samples, info.sample_rate, fmt.sample_rate)
    return samples_to_bytes(samples)


def load_wav(path: str | os.PathLike, fmt: AudioFormat = DEFAULT_FORMAT, strict: bool = False) -> tuple[bytes, WavInfo, bool]:
    """Return (pcm in fmt, original info, converted?)."""
    info, data = read_wav(path)
    if matches(info, fmt):
        return data, info, False
    if strict:
        raise AudioFormatError(
            f"{path}: {info.sample_rate} Hz/{info.channels} ch/{8 * info.sample_width}-bit "
            f"does not match {fmt} (strict mode)"
        )
    return convert_to_format(data, info, fmt), info, True


def write_wav(path: str | os.PathLike, data: bytes, fmt: AudioFormat = DEFAULT_FORMAT, overwrite: bool = False) -> None:
    with WavFileSink(path, fmt, overwrite=overwrite) as sink:
        sink.start()
        sink.write_chunk(data)


class WavFileSource(MemorySource):
    """Chunks a WAV file in the target format (optionally real-time paced / looping)."""

    def __init__(self, path: str | os.PathLike, fmt: AudioFormat = DEFAULT_FORMAT, realtime: bool = False,
                 loop: bool = False, strict: bool = False) -> None:
        pcm, info, converted = load_wav(path, fmt, strict=strict)
        super().__init__(pcm, fmt, realtime=realtime, loop=loop)
        self.path = Path(path)
        self.source_info = info
        self.converted = converted


class WavFileSink:
    """Writes 16-bit PCM WAV. Refuses to overwrite unless overwrite=True."""

    def __init__(self, path: str | os.PathLike, fmt: AudioFormat = DEFAULT_FORMAT, overwrite: bool = False) -> None:
        self.fmt = fmt
        self.path = Path(path)
        if self.path.exists() and not overwrite:
            raise FileExistsError(f"{self.path} exists (use overwrite=True)")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._wav = wave.open(str(self.path), "wb")
        self._wav.setnchannels(fmt.channels)
        self._wav.setsampwidth(fmt.sample_width)
        self._wav.setframerate(fmt.sample_rate)
        self._state = StreamState.CREATED
        self.stats = AudioStats()

    @property
    def state(self) -> StreamState:
        return self._state

    def start(self) -> None:
        if self._state is StreamState.CLOSED:
            raise AudioStateError("WAV sink is closed")
        self._state = StreamState.RUNNING

    def stop(self) -> None:
        if self._state is StreamState.RUNNING:
            self._state = StreamState.STOPPED

    def write_chunk(self, data: bytes) -> None:
        if self._state is StreamState.CLOSED:
            raise AudioStateError("WAV sink is closed")
        if len(data) % self.fmt.bytes_per_frame:
            raise AudioFormatError("chunk is not a whole number of frames")
        self._wav.writeframes(data)
        self.stats.chunks += 1
        self.stats.bytes += len(data)

    def close(self) -> None:
        if self._state is StreamState.CLOSED:
            return
        try:
            self._wav.close()  # patches the header sizes
        finally:
            self._state = StreamState.CLOSED

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

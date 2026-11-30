"""Shared interfaces, lifecycle states and statistics for audio sources/sinks."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Optional, Protocol, runtime_checkable

from .format import AudioFormat
from .pcm import SILENCE_DBFS


class StreamState(Enum):
    CREATED = "created"
    RUNNING = "running"
    STOPPED = "stopped"
    CLOSED = "closed"
    ERROR = "error"


@dataclass
class AudioStats:
    chunks: int = 0          # chunks produced (source) or callbacks served (sink)
    bytes: int = 0
    overruns: int = 0        # data dropped because a bounded buffer was full
    underruns: int = 0       # playback needed data that was not there (silence played)
    status_flags: int = 0    # PortAudio callbacks reporting over/underflow
    callback_errors: int = 0
    last_peak_dbfs: float = SILENCE_DBFS
    last_error: Optional[str] = None

    def snapshot(self) -> dict:
        return asdict(self)


@runtime_checkable
class AudioSource(Protocol):
    fmt: AudioFormat

    def start(self) -> None: ...
    def stop(self) -> None: ...
    def close(self) -> None: ...
    def read_chunk(self, timeout: Optional[float] = None) -> Optional[bytes]: ...

    @property
    def at_end(self) -> bool: ...


@runtime_checkable
class AudioSink(Protocol):
    fmt: AudioFormat

    def start(self) -> None: ...
    def stop(self) -> None: ...
    def close(self) -> None: ...
    def write_chunk(self, data: bytes) -> None: ...

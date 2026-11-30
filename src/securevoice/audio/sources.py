"""In-memory PCM source/sink (used by WAV I/O, synthetic fixtures and tests)."""

from __future__ import annotations

import threading
import time
from typing import Optional

from .base import AudioStats, StreamState
from .errors import AudioFormatError, AudioStateError
from .format import DEFAULT_FORMAT, AudioFormat


class MemorySource:
    """Serves PCM bytes as fixed-size chunks; the final chunk may be shorter.

    realtime=True paces chunks at the audio rate (like a microphone);
    realtime=False returns them as fast as they are requested.
    """

    def __init__(self, pcm: bytes, fmt: AudioFormat = DEFAULT_FORMAT, realtime: bool = False, loop: bool = False) -> None:
        if len(pcm) % fmt.bytes_per_frame:
            raise AudioFormatError("PCM length is not a whole number of frames")
        self.fmt = fmt
        self.realtime = realtime
        self.loop = loop
        self._pcm = bytes(pcm)
        self._pos = 0
        self._state = StreamState.CREATED
        self._t0 = 0.0
        self._emitted_s = 0.0
        self._stop_event = threading.Event()
        self.stats = AudioStats()

    @property
    def state(self) -> StreamState:
        return self._state

    @property
    def pcm(self) -> bytes:
        return self._pcm

    @property
    def duration_s(self) -> float:
        return self.fmt.duration_of(len(self._pcm))

    def start(self) -> None:
        if self._state is StreamState.CLOSED:
            raise AudioStateError("source is closed")
        if self._state is not StreamState.RUNNING:
            self._stop_event.clear()
            self._t0 = time.monotonic()
            self._emitted_s = 0.0
            self._state = StreamState.RUNNING

    def stop(self) -> None:
        if self._state is StreamState.RUNNING:
            self._state = StreamState.STOPPED
            self._stop_event.set()

    def close(self) -> None:
        self._state = StreamState.CLOSED
        self._stop_event.set()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def at_end(self) -> bool:
        if self._state is StreamState.CLOSED:
            return True
        return not self.loop and self._pos >= len(self._pcm)

    def read_chunk(self, timeout: Optional[float] = None) -> Optional[bytes]:
        if self._state is StreamState.CREATED:
            raise AudioStateError("start() the source before reading")
        if self._state is not StreamState.RUNNING:
            return None
        if self._pos >= len(self._pcm):
            if not (self.loop and self._pcm):
                return None
            self._pos = 0
        chunk = self._pcm[self._pos:self._pos + self.fmt.bytes_per_chunk]
        self._pos += len(chunk)
        if self.realtime:
            wait = self._t0 + self._emitted_s - time.monotonic()
            if wait > 0 and self._stop_event.wait(wait):
                return None
            self._emitted_s += self.fmt.duration_of(len(chunk))
        self.stats.chunks += 1
        self.stats.bytes += len(chunk)
        return chunk


class MemorySink:
    """Collects written PCM in memory."""

    def __init__(self, fmt: AudioFormat = DEFAULT_FORMAT) -> None:
        self.fmt = fmt
        self._data = bytearray()
        self._state = StreamState.CREATED
        self.stats = AudioStats()

    @property
    def state(self) -> StreamState:
        return self._state

    def start(self) -> None:
        if self._state is StreamState.CLOSED:
            raise AudioStateError("sink is closed")
        self._state = StreamState.RUNNING

    def stop(self) -> None:
        if self._state is StreamState.RUNNING:
            self._state = StreamState.STOPPED

    def close(self) -> None:
        self._state = StreamState.CLOSED

    def write_chunk(self, data: bytes) -> None:
        if self._state is StreamState.CLOSED:
            raise AudioStateError("sink is closed")
        if len(data) % self.fmt.bytes_per_frame:
            raise AudioFormatError("chunk is not a whole number of frames")
        self._data += data
        self.stats.chunks += 1
        self.stats.bytes += len(data)

    @property
    def data(self) -> bytes:
        return bytes(self._data)

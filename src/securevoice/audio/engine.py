"""Moving audio between sources and sinks, including simultaneous (duplex) operation."""

from __future__ import annotations

import threading
import time
from typing import Optional

from .base import AudioSink, AudioSource


def pump(
    source: AudioSource,
    sink: AudioSink,
    *,
    max_seconds: Optional[float] = None,
    stop_event: Optional[threading.Event] = None,
    read_timeout: float = 0.25,
) -> int:
    """Copy chunks until the source ends, max_seconds of audio moved, or stop_event set.

    Returns the number of bytes moved. Does not start/stop/close the endpoints.
    """
    limit = None if max_seconds is None else int(max_seconds * source.fmt.bytes_per_second)
    moved = 0
    while stop_event is None or not stop_event.is_set():
        if limit is not None and moved >= limit:
            break
        chunk = source.read_chunk(read_timeout)
        if chunk is None:
            if source.at_end:
                break
            continue  # timeout on a live source
        if limit is not None and moved + len(chunk) > limit:
            chunk = chunk[: limit - moved]
        sink.write_chunk(chunk)
        moved += len(chunk)
    return moved


class DuplexSession:
    """Runs capture->record and playback-source->speaker at the same time.

    Typical one-laptop test: play a WAV fixture on the speakers while the
    microphone is recorded to a WAV file (no live mic->speaker path, so no
    acoustic feedback loop).
    """

    def __init__(self, capture: AudioSource, record: AudioSink, playback_source: AudioSource,
                 speaker: AudioSink, max_seconds: Optional[float] = None) -> None:
        self.capture, self.record = capture, record
        self.playback_source, self.speaker = playback_source, speaker
        self.max_seconds = max_seconds
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.bytes_recorded = 0
        self.bytes_played = 0
        self.errors: list[str] = []

    def _run(self, name: str, src: AudioSource, dst: AudioSink) -> None:
        try:
            moved = pump(src, dst, max_seconds=self.max_seconds, stop_event=self._stop)
            if name == "record":
                self.bytes_recorded = moved
            else:
                self.bytes_played = moved
        except Exception as exc:
            self.errors.append(f"{name}: {exc!r}")
            self._stop.set()

    def start(self) -> None:
        for endpoint in (self.record, self.speaker, self.capture, self.playback_source):
            endpoint.start()
        self._threads = [
            threading.Thread(target=self._run, args=("record", self.capture, self.record), daemon=True),
            threading.Thread(target=self._run, args=("play", self.playback_source, self.speaker), daemon=True),
        ]
        for t in self._threads:
            t.start()

    def wait(self, timeout: Optional[float] = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        for t in self._threads:
            t.join(None if deadline is None else max(0.0, deadline - time.monotonic()))
        return not any(t.is_alive() for t in self._threads)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2.0)

    def close(self) -> None:
        self.stop()
        for endpoint in (self.capture, self.playback_source, self.speaker, self.record):
            try:
                endpoint.close()
            except Exception as exc:
                self.errors.append(f"close: {exc!r}")

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

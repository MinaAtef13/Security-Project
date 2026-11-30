"""Live microphone capture and speaker playback (PortAudio via sounddevice).

Callbacks run on PortAudio's thread: they never block, never raise, and only
move bytes between the device and bounded buffers. Lifecycle:

    CREATED --start--> RUNNING --stop--> STOPPED --start--> RUNNING
       any --close--> CLOSED (idempotent, always releases the device)
    RUNNING --device lost--> ERROR (close and recreate to recover)
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Optional, Sequence

from .base import AudioStats, StreamState
from .buffers import BoundedChunkQueue, PlaybackBuffer
from .devices import DEFAULT_HOSTAPI_PREFERENCE, DeviceSpec, StreamSettings, get_backend, select_stream_settings
from .errors import AudioDeviceError, AudioFormatError, AudioStateError
from .format import DEFAULT_FORMAT, AudioFormat
from .pcm import peak_dbfs

log = logging.getLogger("securevoice.audio")


class _PortAudioStream:
    kind = ""

    def __init__(
        self,
        fmt: AudioFormat,
        device: DeviceSpec,
        hostapi_preference: Sequence[str],
        backend: Any,
        latency: Any,
    ) -> None:
        self.fmt = fmt
        self._device_spec = device
        self._hostapi_preference = tuple(hostapi_preference)
        self._backend = backend
        self._latency = latency
        self._stream: Any = None
        self._state = StreamState.CREATED
        self._lock = threading.RLock()
        self._stopping = False
        self._muted = False
        self.settings: Optional[StreamSettings] = None
        self.stats = AudioStats()

    # ---- lifecycle -------------------------------------------------------
    @property
    def state(self) -> StreamState:
        return self._state

    @property
    def muted(self) -> bool:
        return self._muted

    def set_muted(self, muted: bool) -> None:
        self._muted = bool(muted)

    def start(self) -> None:
        with self._lock:
            if self._state is StreamState.CLOSED:
                raise AudioStateError(f"{self.kind} stream is closed")
            if self._state is StreamState.ERROR:
                raise AudioStateError(f"{self.kind} stream failed ({self.stats.last_error}); close and recreate it")
            if self._state is StreamState.RUNNING:
                return
            if self._stream is None:
                self._open()
            try:
                self._stream.start()
            except Exception as exc:
                self.stats.last_error = f"start failed: {exc}"
                raise AudioDeviceError(f"could not start {self.kind} stream: {exc}") from exc
            self._state = StreamState.RUNNING
            log.info("%s stream started: %s, %s", self.kind, self.settings, self.fmt)

    def stop(self) -> None:
        with self._lock:
            if self._state is not StreamState.RUNNING:
                return
            self._stopping = True
            try:
                self._stream.stop()
            except Exception as exc:
                self.stats.last_error = f"stop failed: {exc}"
            finally:
                self._stopping = False
            self._state = StreamState.STOPPED
            log.info("%s stream stopped", self.kind)

    def close(self) -> None:
        with self._lock:
            if self._state is StreamState.CLOSED:
                return
            self._stopping = True
            try:
                if self._stream is not None:
                    try:
                        self._stream.stop()
                    except Exception:
                        pass
                    self._stream.close()
            except Exception as exc:
                self.stats.last_error = f"close failed: {exc}"
            finally:
                self._stream = None
                self._stopping = False
                self._state = StreamState.CLOSED
                self._on_closed()
            log.info("%s stream closed", self.kind)

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- internals -------------------------------------------------------
    def _open(self) -> None:
        backend = self._backend or get_backend()
        self._backend = backend
        self.settings = select_stream_settings(
            self.fmt, self.kind, self._device_spec, self._hostapi_preference, backend
        )
        factory = backend.RawInputStream if self.kind == "input" else backend.RawOutputStream
        try:
            self._stream = factory(
                samplerate=self.fmt.sample_rate,
                blocksize=self.fmt.frames_per_chunk,
                device=self.settings.device,
                channels=self.fmt.channels,
                dtype="int16",
                latency=self._latency,
                extra_settings=self.settings.extra_settings,
                callback=self._callback,
                finished_callback=self._on_finished,
            )
        except Exception as exc:
            raise AudioDeviceError(f"could not open {self.kind} stream on {self.settings}: {exc}") from exc

    def _on_finished(self) -> None:
        # Called from PortAudio's thread: no locking here (stop() may be waiting).
        if not self._stopping and self._state is StreamState.RUNNING:
            self._state = StreamState.ERROR
            self.stats.last_error = "stream finished unexpectedly (device unplugged or driver error?)"
            log.warning("%s stream: %s", self.kind, self.stats.last_error)

    def _on_closed(self) -> None:
        pass

    def _callback(self, *args) -> None:  # pragma: no cover - overridden
        raise NotImplementedError


class MicrophoneSource(_PortAudioStream):
    """Live capture -> fixed-size PCM chunks in a bounded queue (drop-oldest)."""

    kind = "input"

    def __init__(
        self,
        fmt: AudioFormat = DEFAULT_FORMAT,
        device: DeviceSpec = None,
        hostapi_preference: Sequence[str] = DEFAULT_HOSTAPI_PREFERENCE,
        queue_chunks: int = 10,
        backend: Any = None,
        latency: Any = "low",
    ) -> None:
        super().__init__(fmt, device, hostapi_preference, backend, latency)
        self._queue = BoundedChunkQueue(queue_chunks)
        self._pending = bytearray()

    def _callback(self, indata, frames, time_info, status) -> None:
        try:
            if status:
                self.stats.status_flags += 1
            data = bytes(indata)
            if self._muted:
                data = bytes(len(data))
            self._pending += data
            size = self.fmt.bytes_per_chunk
            while len(self._pending) >= size:
                chunk = bytes(self._pending[:size])
                del self._pending[:size]
                self.stats.chunks += 1
                self.stats.bytes += size
                if not self._queue.put(chunk):
                    self.stats.overruns += 1
            self.stats.last_peak_dbfs = peak_dbfs(data)
        except Exception as exc:  # never let an exception escape into PortAudio
            self.stats.callback_errors += 1
            self.stats.last_error = f"capture callback: {exc!r}"

    def read_chunk(self, timeout: Optional[float] = None) -> Optional[bytes]:
        """Next captured chunk, or None on timeout or after close."""
        if self._state is StreamState.CREATED:
            raise AudioStateError("start() the microphone before reading")
        return self._queue.get(timeout)

    @property
    def at_end(self) -> bool:
        return self._state in (StreamState.CLOSED, StreamState.ERROR) and len(self._queue) == 0

    @property
    def queued_chunks(self) -> int:
        return len(self._queue)

    def _on_closed(self) -> None:
        self._queue.close()


class SpeakerSink(_PortAudioStream):
    """Playback from a PlaybackBuffer (prefill, silence on underrun, drop-oldest on overrun)."""

    kind = "output"

    def __init__(
        self,
        fmt: AudioFormat = DEFAULT_FORMAT,
        device: DeviceSpec = None,
        hostapi_preference: Sequence[str] = DEFAULT_HOSTAPI_PREFERENCE,
        prefill_chunks: int = 3,
        max_buffer_chunks: int = 10,
        backend: Any = None,
        latency: Any = "low",
    ) -> None:
        super().__init__(fmt, device, hostapi_preference, backend, latency)
        if not 0 <= prefill_chunks <= max_buffer_chunks:
            raise ValueError("need 0 <= prefill_chunks <= max_buffer_chunks")
        self._buffer = PlaybackBuffer(
            frame_bytes=fmt.bytes_per_frame,
            prefill_bytes=prefill_chunks * fmt.bytes_per_chunk,
            max_bytes=max_buffer_chunks * fmt.bytes_per_chunk,
        )

    def write_chunk(self, data: bytes) -> None:
        if self._state is StreamState.CLOSED:
            raise AudioStateError("speaker is closed")
        try:
            dropped = self._buffer.write(data)
        except AudioFormatError:
            raise
        if dropped:
            self.stats.overruns += 1

    def _callback(self, outdata, frames, time_info, status) -> None:
        n = len(outdata)
        try:
            if status:
                self.stats.status_flags += 1
            data, underrun = self._buffer.read(n)
            if underrun:
                self.stats.underruns += 1
            if self._muted:
                data = bytes(n)
            outdata[:] = data
            self.stats.chunks += 1
            self.stats.bytes += n
            self.stats.last_peak_dbfs = peak_dbfs(data)
        except Exception as exc:
            self.stats.callback_errors += 1
            self.stats.last_error = f"playback callback: {exc!r}"
            try:
                outdata[:] = bytes(n)
            except Exception:
                pass

    def drain(self, timeout: float = 10.0) -> bool:
        """Mark end of stream and wait until buffered audio has been handed to the device."""
        self._buffer.end_of_stream()
        deadline = time.monotonic() + timeout
        while self._buffer.available and time.monotonic() < deadline:
            if self._state is not StreamState.RUNNING:
                return False
            time.sleep(0.01)
        if self._buffer.available:
            return False
        # Let the device play the last block(s) it already received.
        tail = self.fmt.chunk_ms / 1000 * 2
        try:
            tail += float(self._stream.latency) if self._stream is not None else 0.0
        except Exception:
            pass
        time.sleep(min(tail, max(0.0, deadline - time.monotonic())))
        return True

    @property
    def buffered_bytes(self) -> int:
        return self._buffer.available

    @property
    def at_end(self) -> bool:
        return self._state in (StreamState.CLOSED, StreamState.ERROR)

    def _on_closed(self) -> None:
        self._buffer.clear()

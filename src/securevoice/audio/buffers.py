"""Thread-safe bounded buffers used between audio callbacks and other threads."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Optional

from .errors import AudioFormatError


class BoundedChunkQueue:
    """FIFO of byte chunks with a hard size limit.

    put() never blocks (safe inside an audio callback): when the queue is full
    the OLDEST chunk is dropped so latency cannot grow without bound.
    """

    def __init__(self, maxlen: int) -> None:
        if maxlen < 1:
            raise ValueError("maxlen must be >= 1")
        self.maxlen = maxlen
        self._items: deque[bytes] = deque()
        self._cond = threading.Condition()
        self._closed = False
        self.overruns = 0
        self.put_count = 0
        self.get_count = 0

    def put(self, chunk: bytes) -> bool:
        """Append chunk; return False if an old chunk had to be dropped."""
        with self._cond:
            if self._closed:
                return False
            dropped = False
            if len(self._items) >= self.maxlen:
                self._items.popleft()
                self.overruns += 1
                dropped = True
            self._items.append(chunk)
            self.put_count += 1
            self._cond.notify()
            return not dropped

    def get(self, timeout: Optional[float] = None) -> Optional[bytes]:
        """Return the next chunk, or None on timeout / when closed and empty."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cond:
            while not self._items:
                if self._closed:
                    return None
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return None
                self._cond.wait(remaining)
            self.get_count += 1
            return self._items.popleft()

    def get_nowait(self) -> Optional[bytes]:
        return self.get(timeout=0)

    def clear(self) -> None:
        with self._cond:
            self._items.clear()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    @property
    def closed(self) -> bool:
        return self._closed

    def __len__(self) -> int:
        with self._cond:
            return len(self._items)


class PlaybackBuffer:
    """Byte FIFO feeding the output callback, with prefill (jitter) and limits.

    - Until `prefill_bytes` are buffered, read() returns silence ("priming").
    - Once primed, a short read is an UNDERRUN: available bytes + zero padding
      are returned, the counter increases and the buffer re-primes.
    - write() beyond `max_bytes` drops the OLDEST bytes (OVERRUN), frame-aligned.
    - After end_of_stream(), remaining data plays out without counting the final
      shortfall as an underrun.
    """

    def __init__(self, frame_bytes: int, prefill_bytes: int, max_bytes: int) -> None:
        if frame_bytes < 1 or prefill_bytes < 0 or max_bytes < frame_bytes:
            raise ValueError("invalid buffer sizes")
        if prefill_bytes % frame_bytes or max_bytes % frame_bytes:
            raise ValueError("sizes must be multiples of frame_bytes")
        if prefill_bytes > max_bytes:
            raise ValueError("prefill_bytes must not exceed max_bytes")
        self.frame_bytes = frame_bytes
        self.prefill_bytes = prefill_bytes
        self.max_bytes = max_bytes
        self._buf = bytearray()
        self._lock = threading.Lock()
        self._primed = prefill_bytes == 0
        self._eos = False
        self.underruns = 0
        self.overruns = 0
        self.dropped_bytes = 0

    def write(self, data: bytes) -> int:
        """Queue PCM; return number of old bytes dropped (0 if none)."""
        if len(data) % self.frame_bytes:
            raise AudioFormatError("write length is not a whole number of frames")
        with self._lock:
            self._eos = False
            self._buf += data
            excess = len(self._buf) - self.max_bytes
            if excess > 0:
                excess += (-excess) % self.frame_bytes
                del self._buf[:excess]
                self.overruns += 1
                self.dropped_bytes += excess
                return excess
            return 0

    def read(self, nbytes: int) -> tuple[bytes, bool]:
        """Return (exactly nbytes of PCM, underrun_occurred)."""
        with self._lock:
            if not self._primed:
                if len(self._buf) >= self.prefill_bytes or (self._eos and self._buf):
                    self._primed = True
                else:
                    return bytes(nbytes), False
            if len(self._buf) >= nbytes:
                out = bytes(self._buf[:nbytes])
                del self._buf[:nbytes]
                return out, False
            out = bytes(self._buf) + bytes(nbytes - len(self._buf))
            self._buf.clear()
            if self._eos:
                return out, False
            self._primed = self.prefill_bytes == 0  # re-prime before resuming
            self.underruns += 1
            return out, True

    def end_of_stream(self) -> None:
        with self._lock:
            self._eos = True

    def clear(self) -> None:
        with self._lock:
            self._buf.clear()
            self._primed = self.prefill_bytes == 0

    @property
    def available(self) -> int:
        with self._lock:
            return len(self._buf)

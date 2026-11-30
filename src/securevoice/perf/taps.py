"""Timestamp taps and the echo bridge for one-clock latency measurement.

Method (documented in docs/performance.md, "Latency"):
  * The Source wraps its audio source and sink in TimestampTapSource / TimestampTapSink. Every
    chunk handed to the link and every chunk released by the link is stamped with
    time.perf_counter_ns() of the SAME process, together with a short content hash.
  * The Destination runs an EchoBridge: what it receives (after AES-GCM verification and
    classical decoding) is sent straight back (re-encrypted with all three layers). The bridge
    measures how long each chunk waited inside the Destination, on the Destination's clock.
  * Round trip per chunk = t_recv - t_send on the Source clock; the Destination dwell is a
    duration on the Destination clock. Only durations are combined, never timestamps from two
    different clocks. With a lossless link the echoed chunk is byte-identical, so chunks are
    matched by content hash (synthetic seeded noise makes every 20 ms chunk unique).
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque
from typing import Optional

from ..audio.format import AudioFormat


def chunk_key(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=8).hexdigest()


class TimestampTapSource:
    """Wraps an AudioSource; records (index, t_ns, key) for every chunk handed to the link."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.fmt: AudioFormat = inner.fmt
        self.records: list[tuple[int, int, str]] = []

    def start(self): self.inner.start()
    def stop(self): self.inner.stop()
    def close(self): self.inner.close()

    @property
    def at_end(self) -> bool:
        return self.inner.at_end

    def read_chunk(self, timeout: Optional[float] = None) -> Optional[bytes]:
        chunk = self.inner.read_chunk(timeout)
        if chunk:
            self.records.append((len(self.records), time.perf_counter_ns(), chunk_key(chunk)))
        return chunk


class TimestampTapSink:
    """Records (index, t_ns, key) for every chunk released by the link; forwards to inner sink."""

    def __init__(self, fmt: AudioFormat, inner=None) -> None:
        self.inner = inner
        self.fmt = fmt
        self.records: list[tuple[int, int, str]] = []
        self._last_ns: Optional[int] = None
        self.max_gap_ms = 0.0

    def start(self):
        if self.inner is not None:
            self.inner.start()

    def stop(self):
        if self.inner is not None:
            self.inner.stop()

    def close(self):
        if self.inner is not None:
            self.inner.close()

    def write_chunk(self, data: bytes) -> None:
        now = time.perf_counter_ns()
        if self._last_ns is not None:
            self.max_gap_ms = max(self.max_gap_ms, (now - self._last_ns) / 1e6)
        self._last_ns = now
        self.records.append((len(self.records), now, chunk_key(data)))
        if self.inner is not None:
            self.inner.write_chunk(data)

    def take_max_gap_ms(self) -> float:
        g, self.max_gap_ms = self.max_gap_ms, 0.0
        return g


class EchoBridge:
    """Destination-side loopback: chunks written to .sink come back out of .source in order.
    dwell_ns[i] is the time chunk i spent inside the bridge (Destination clock)."""

    def __init__(self, fmt: AudioFormat, idle_end_s: float = 2.0) -> None:
        self.fmt = fmt
        self._q: deque[tuple[bytes, int]] = deque()
        self._cond = threading.Condition()
        self._closed = False
        self._got_any = False
        self._last_in = time.monotonic()
        self.idle_end_s = idle_end_s
        self.dwell: list[tuple[str, int]] = []
        self.sink = _EchoSink(self)
        self.source = _EchoSource(self)

    def _put(self, data: bytes) -> None:
        with self._cond:
            self._q.append((data, time.perf_counter_ns()))
            self._got_any = True
            self._last_in = time.monotonic()
            self._cond.notify_all()

    def _get(self, timeout: Optional[float]) -> Optional[bytes]:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cond:
            while not self._q:
                if self._closed:
                    return None
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return None
                self._cond.wait(remaining if remaining is not None else 0.1)
            data, t_in = self._q.popleft()
        self.dwell.append((chunk_key(data), time.perf_counter_ns() - t_in))
        return data

    @property
    def at_end(self) -> bool:
        with self._cond:
            if self._q:
                return False
            return self._closed or (self._got_any and time.monotonic() - self._last_in > self.idle_end_s)

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()


class _EchoSink:
    def __init__(self, bridge: EchoBridge) -> None:
        self._b, self.fmt = bridge, bridge.fmt

    def start(self): pass
    def stop(self): pass
    def close(self): self._b.close()

    def write_chunk(self, data: bytes) -> None:
        self._b._put(data)


class _EchoSource:
    def __init__(self, bridge: EchoBridge) -> None:
        self._b, self.fmt = bridge, bridge.fmt

    def start(self): pass
    def stop(self): pass
    def close(self): self._b.close()

    @property
    def at_end(self) -> bool:
        return self._b.at_end

    def read_chunk(self, timeout: Optional[float] = None) -> Optional[bytes]:
        return self._b._get(timeout)


def match_round_trips(sent: list[tuple[int, int, str]], received: list[tuple[int, int, str]],
                      dwell: Optional[dict[str, int]] = None) -> list[dict]:
    """Pair sent and echoed chunks by content hash (first occurrence each)."""
    first_rx: dict[str, int] = {}
    for _, t, key in received:
        first_rx.setdefault(key, t)
    rows = []
    for idx, t_send, key in sent:
        t_recv = first_rx.get(key)
        if t_recv is None:
            continue
        rtt = (t_recv - t_send) / 1e6
        d = (dwell or {}).get(key)
        rows.append({"chunk": idx, "rtt_ms": rtt, "dest_dwell_ms": None if d is None else d / 1e6,
                     "rtt_minus_dwell_ms": None if d is None else rtt - d / 1e6})
    return rows

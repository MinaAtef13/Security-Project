"""One TCP connection carrying length-prefixed frames in both directions.

Threads (both daemon, named "sv-<name>-reader" / "sv-<name>-writer"):
  reader: select() with a short poll -> recv() -> FrameDecoder -> bounded receive queue
          (if the queue is full the reader waits, so TCP flow control slows the peer)
  writer: bounded send queue -> sendall() (socket timeout = send_timeout)

Status: CONNECTED -> CLOSING -> CLOSED, or FAILED(reason) on any error.
close() is idempotent; teardown always closes the socket and joins the threads.
The connection treats frames as opaque bytes: no crypto, audio or GUI knowledge.
"""

from __future__ import annotations

import itertools
import logging
import select
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

from ..protocol.framing import FrameDecoder, FramingError, TruncatedFrame, encode_frame
from ..protocol.header import MAX_FRAME, MIN_FRAME
from .errors import ConnectionClosedError, SendQueueFull

log = logging.getLogger("securevoice.net")
_ids = itertools.count(1)


class ConnStatus(Enum):
    CONNECTED = "connected"
    CLOSING = "closing"
    CLOSED = "closed"
    FAILED = "failed"


@dataclass
class ConnStats:
    bytes_sent: int = 0
    bytes_received: int = 0
    frames_sent: int = 0
    frames_received: int = 0
    send_dropped: int = 0
    protocol_errors: int = 0
    opened_at: float = field(default_factory=time.monotonic)


class Connection:
    def __init__(
        self,
        sock: socket.socket,
        *,
        name: Optional[str] = None,
        max_frame: int = MAX_FRAME,
        min_frame: int = MIN_FRAME,
        send_queue_size: int = 64,
        recv_queue_size: int = 256,
        idle_timeout: Optional[float] = 5.0,
        send_timeout: float = 5.0,
        poll_interval: float = 0.1,
        on_status: Optional[Callable[["Connection", ConnStatus, str], None]] = None,
    ) -> None:
        if send_queue_size < 1 or recv_queue_size < 1:
            raise ValueError("queue sizes must be >= 1")
        if idle_timeout is not None and idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive or None")
        if send_timeout <= 0 or poll_interval <= 0:
            raise ValueError("timeouts must be positive")
        self.name = name or f"conn{next(_ids)}"
        self._sock = sock
        self._sock.settimeout(send_timeout)
        try:
            self.local_address = sock.getsockname()
            self.peer_address = sock.getpeername()
        except OSError:
            self.local_address = self.peer_address = ("?", 0)
        self.max_frame, self.min_frame = max_frame, min_frame
        self._decoder = FrameDecoder(max_frame, min_frame)
        self._send_q: deque[bytes] = deque()
        self._send_max = send_queue_size
        self._send_cond = threading.Condition()
        self._writer_busy = False
        self._recv_q: deque[bytes] = deque()
        self._recv_max = recv_queue_size
        self._recv_cond = threading.Condition()
        self._idle_timeout = idle_timeout
        self._poll = poll_interval
        self._on_status = on_status
        self._state_lock = threading.Lock()
        self._status = ConnStatus.CONNECTED
        self._reason: Optional[str] = None
        self._torn_down = False
        self._stop = threading.Event()
        self._reader_done = threading.Event()
        self._threads: list[threading.Thread] = []
        self.stats = ConnStats()
        self.last_rx = time.monotonic()

    # ------------------------------------------------------------------ API
    @property
    def status(self) -> ConnStatus:
        return self._status

    @property
    def close_reason(self) -> Optional[str]:
        return self._reason

    @property
    def is_open(self) -> bool:
        return self._status is ConnStatus.CONNECTED

    @property
    def thread_names(self) -> list[str]:
        return [t.name for t in self._threads]

    def start(self) -> "Connection":
        if not self._threads:
            self._threads = [
                threading.Thread(target=self._reader_loop, name=f"sv-{self.name}-reader", daemon=True),
                threading.Thread(target=self._writer_loop, name=f"sv-{self.name}-writer", daemon=True),
            ]
            for t in self._threads:
                t.start()
            log.info("%s connected %s -> %s", self.name, self.local_address, self.peer_address)
        return self

    def send(self, frame: bytes, *, policy: str = "block", timeout: Optional[float] = 2.0) -> None:
        """Queue one frame. policy='block' waits for space (SendQueueFull on timeout);
        policy='drop_oldest' never waits and discards the oldest queued frame instead."""
        if policy not in ("block", "drop_oldest"):
            raise ValueError("policy must be 'block' or 'drop_oldest'")
        data = encode_frame(frame, self.max_frame, self.min_frame)
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._send_cond:
            self._ensure_open()
            while len(self._send_q) >= self._send_max:
                if policy == "drop_oldest":
                    self._send_q.popleft()
                    self.stats.send_dropped += 1
                    break
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise SendQueueFull(f"{self.name}: send queue full for {timeout} s")
                self._send_cond.wait(remaining if remaining is None else min(remaining, self._poll))
                self._ensure_open()
            self._send_q.append(data)
            self._send_cond.notify_all()

    def recv(self, timeout: Optional[float] = None) -> Optional[bytes]:
        """Next frame; None on timeout; ConnectionClosedError once closed and drained."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._recv_cond:
            while not self._recv_q:
                if self._reader_done.is_set() or self._status in (ConnStatus.CLOSED, ConnStatus.FAILED):
                    raise ConnectionClosedError(self._reason or self._status.value)
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return None
                self._recv_cond.wait(self._poll if remaining is None else min(remaining, self._poll))
            frame = self._recv_q.popleft()
            self._recv_cond.notify_all()
            return frame

    def close(self, graceful: bool = True, linger: float = 2.0) -> None:
        with self._state_lock:
            if self._torn_down:
                already = True
            else:
                already = False
                if self._status is ConnStatus.CONNECTED:
                    self._status = ConnStatus.CLOSING
        if already:
            self._join_threads()
            return
        if graceful and self._threads:
            deadline = time.monotonic() + linger
            with self._send_cond:
                while (self._send_q or self._writer_busy) and not self._stop.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._send_cond.wait(min(remaining, 0.05))
            try:
                self._sock.shutdown(socket.SHUT_WR)  # tell the peer we are done sending
            except OSError:
                pass
            self._reader_done.wait(max(0.0, deadline - time.monotonic()))  # wait for peer EOF
        self._teardown(ConnStatus.CLOSED, "closed locally")

    def inject_raw(self, data: bytes) -> None:
        """LAB FAULT INJECTION ONLY: queue bytes WITHOUT length-prefix framing
        (used by the lab relay to simulate a corrupted length prefix)."""
        with self._send_cond:
            self._ensure_open()
            self._send_q.append(bytes(data))
            self._send_cond.notify_all()

    def abort(self, reason: str) -> None:
        """Immediately fail the connection with a reason (no flush, no linger)."""
        self._fail(reason)

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------ internals
    def _ensure_open(self) -> None:
        if self._status is not ConnStatus.CONNECTED:
            raise ConnectionClosedError(self._reason or f"connection {self._status.value}")

    def _reader_loop(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    ready, _, _ = select.select([self._sock], [], [], self._poll)
                except (OSError, ValueError):
                    if not self._stop.is_set():
                        self._fail("socket error while waiting for data")
                    return
                if not ready:
                    if self._idle_timeout is not None and time.monotonic() - self.last_rx > self._idle_timeout:
                        self._fail(f"idle timeout: no data for {self._idle_timeout:g} s")
                        return
                    continue
                try:
                    data = self._sock.recv(65536)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    self._fail("connection reset by peer")
                    return
                except OSError as exc:
                    if not self._stop.is_set():
                        self._fail(f"receive failed: {exc}")
                    return
                if not data:
                    try:
                        self._decoder.eof()
                    except TruncatedFrame as exc:
                        self.stats.protocol_errors += 1
                        self._fail(f"peer closed mid-frame ({exc})")
                        return
                    if self._status is ConnStatus.CONNECTED:
                        self._teardown(ConnStatus.CLOSED, "peer closed the connection")
                    return
                self.last_rx = time.monotonic()
                self.stats.bytes_received += len(data)
                try:
                    frames = self._decoder.feed(data)
                except FramingError as exc:
                    self.stats.protocol_errors += 1
                    self._fail(f"protocol error: {exc}")
                    return
                for frame in frames:
                    if not self._deliver(frame):
                        return
                if self._decoder.error is not None:  # intact frames before a corrupt prefix were delivered
                    self.stats.protocol_errors += 1
                    self._fail(f"protocol error: {self._decoder.error}")
                    return
        finally:
            self._reader_done.set()
            with self._recv_cond:
                self._recv_cond.notify_all()

    def _deliver(self, frame: bytes) -> bool:
        with self._recv_cond:
            while len(self._recv_q) >= self._recv_max:
                if self._stop.is_set():
                    return False
                self._recv_cond.wait(self._poll)
            self._recv_q.append(frame)
            self.stats.frames_received += 1
            self._recv_cond.notify_all()
        return True

    def _writer_loop(self) -> None:
        while True:
            with self._send_cond:
                while not self._send_q and not self._stop.is_set():
                    self._send_cond.wait(self._poll)
                if self._stop.is_set():
                    return
                data = self._send_q.popleft()
                self._writer_busy = True
                self._send_cond.notify_all()
            try:
                self._sock.sendall(data)
                self.stats.frames_sent += 1
                self.stats.bytes_sent += len(data)
            except socket.timeout:
                self._fail("send timed out (peer not reading?)")
                return
            except OSError as exc:
                if not self._stop.is_set():
                    self._fail(f"send failed: {exc}")
                return
            finally:
                with self._send_cond:
                    self._writer_busy = False
                    self._send_cond.notify_all()

    def _fail(self, reason: str) -> None:
        self._teardown(ConnStatus.FAILED, reason)

    def _teardown(self, status: ConnStatus, reason: str) -> None:
        with self._state_lock:
            if self._torn_down:
                return
            self._torn_down = True
            self._status = status
            self._reason = self._reason or reason
        self._stop.set()
        for how in (socket.SHUT_RDWR,):
            try:
                self._sock.shutdown(how)
            except OSError:
                pass
        try:
            self._sock.close()
        except OSError:
            pass
        with self._send_cond:
            self._send_cond.notify_all()
        with self._recv_cond:
            self._recv_cond.notify_all()
        self._join_threads()
        (log.warning if status is ConnStatus.FAILED else log.info)("%s %s: %s", self.name, status.value, self._reason)
        if self._on_status is not None:
            try:
                self._on_status(self, status, self._reason)
            except Exception:  # never let a UI callback break teardown
                log.exception("status callback failed")

    def _join_threads(self) -> None:
        current = threading.current_thread()
        for t in self._threads:
            if t is not current and t.ident is not None:  # a thread may not be started yet if we fail instantly
                t.join(timeout=3.0)

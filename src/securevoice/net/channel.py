"""MessageChannel: typed messages with the 32-byte header on top of a Connection.

Adds per-direction sequence numbers, header validation, session-id check,
replay/reorder rejection (seq must increase), gap counting, PING/PONG RTT
keepalive and BYE.

Secure mode (Phase 4, secure=True):
  - HELLO / HELLO_ACK are the only messages ever sent in clear.
  - After install_protector(p), EVERY other message (CONFIRM, AUDIO, PING,
    PONG, BYE) is sealed with p.seal(header, body) and opened with p.open().
  - open() failures are dropped and counted (auth_failures) BEFORE any other
    processing; the replay/seq check runs only on AUTHENTICATED frames, so a
    forged frame cannot advance the sequence window.
  - Protected-type frames that arrive before the protector is installed are
    held (bounded) and processed once it is.
  - Too many authentication failures in a short window abort the link.
The channel only knows the FrameProtector interface; it imports no crypto.
"""

from __future__ import annotations

import logging
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

from ..protocol.codec import FrameProtector
from ..protocol.header import HEADER_SIZE, MAX_BODY, Direction, FrameHeader, HeaderError, MsgType
from .connection import Connection
from .errors import ChannelClosedError, ConnectionClosedError, NetError, SendQueueFull

log = logging.getLogger("securevoice.net")
_PING = struct.Struct(">Q")
CLEAR_TYPES = (MsgType.HELLO, MsgType.HELLO_ACK)


class Role(Enum):
    SOURCE = "source"
    DESTINATION = "destination"

    @property
    def send_direction(self) -> Direction:
        return Direction.S2D if self is Role.SOURCE else Direction.D2S

    @property
    def expected_direction(self) -> Direction:
        return Direction.D2S if self is Role.SOURCE else Direction.S2D


@dataclass
class Message:
    header: FrameHeader
    body: bytes  # plaintext body (already opened in secure mode)


@dataclass
class ChannelStats:
    messages_sent: int = 0
    messages_received: int = 0
    pings_sent: int = 0
    pongs_received: int = 0
    last_rtt_ms: Optional[float] = None
    avg_rtt_ms: Optional[float] = None
    header_errors: int = 0
    direction_errors: int = 0
    session_rejects: int = 0
    seq_rejects: int = 0
    seq_gaps: int = 0
    auth_failures: int = 0
    unexpected_clear: int = 0
    pending_dropped: int = 0
    bye_received: bool = False
    bye_reason: Optional[str] = None


def _now_ms() -> int:
    return int(time.time() * 1000) & 0xFFFFFFFF


class MessageChannel:
    def __init__(self, conn: Connection, role: Role, *, ping_interval: Optional[float] = 1.0,
                 inbox_size: int = 256, max_header_errors: int = 50, secure: bool = False,
                 max_auth_failures: int = 50, auth_failure_window: float = 5.0, max_pending: int = 32) -> None:
        self.conn = conn
        self.role = role
        self.secure = secure
        self.session_id = bytes(8)
        self._session_locked = False
        self._ping_interval = ping_interval
        self._max_header_errors = max_header_errors
        self._send_lock = threading.Lock()
        self._next_seq = 0
        self._last_rx_seq = -1
        self._inbox: deque[Message] = deque()
        self._inbox_max = inbox_size
        self._inbox_cond = threading.Condition()
        self._stop = threading.Event()
        self._dispatch_done = threading.Event()
        self._threads: list[threading.Thread] = []
        self._rtt_count = 0
        self._protector: Optional[FrameProtector] = None
        self._confirmed = False
        self._pending: deque[tuple[FrameHeader, bytes]] = deque()
        self._max_pending = max_pending
        self._prot_lock = threading.Lock()
        self._auth_fail_times: deque[float] = deque()
        self._max_auth_failures = max_auth_failures
        self._auth_window = auth_failure_window
        self.stats = ChannelStats()

    # ------------------------------------------------------------------ API
    def start(self) -> "MessageChannel":
        if not self._threads:
            self._threads.append(threading.Thread(target=self._dispatch_loop, name=f"sv-{self.conn.name}-dispatch", daemon=True))
            if self._ping_interval:
                self._threads.append(threading.Thread(target=self._ping_loop, name=f"sv-{self.conn.name}-ping", daemon=True))
            for t in self._threads:
                t.start()
        return self

    def lock_session(self, session_id: bytes) -> None:
        if len(session_id) != 8:
            raise ValueError("session_id must be 8 bytes")
        self.session_id = bytes(session_id)
        self._session_locked = True

    def install_protector(self, protector: FrameProtector) -> None:
        if not self.secure:
            raise NetError("install_protector requires a channel created with secure=True")
        with self._prot_lock:
            if self._protector is not None:
                raise NetError("protector already installed")
            self._protector = protector

    def mark_confirmed(self) -> None:
        if self._protector is None:
            raise NetError("cannot confirm a session without a protector")
        self._confirmed = True

    @property
    def protected(self) -> bool:
        return self._protector is not None

    @property
    def confirmed(self) -> bool:
        return self._confirmed

    @property
    def is_open(self) -> bool:
        return self.conn.is_open

    def send(self, msg_type: MsgType, body: bytes = b"", *, flags: int = 0, policy: str = "block",
             timeout: Optional[float] = 2.0) -> FrameHeader:
        return self.send_built(msg_type, len(body), lambda _h: body, flags=flags, policy=policy, timeout=timeout)

    def send_built(self, msg_type: MsgType, payload_len: int, build: Callable[[FrameHeader], bytes], *,
                   flags: int = 0, policy: str = "block", timeout: Optional[float] = 2.0) -> FrameHeader:
        """Allocate the next seq, build the header first, then the body (plaintext length
        payload_len), seal it if protected, and queue the frame. Seq order == queue order."""
        with self._send_lock:
            prot = self._protector
            sealed = prot is not None and msg_type not in CLEAR_TYPES
            if self.secure and prot is None and msg_type not in CLEAR_TYPES + (MsgType.BYE,):
                raise NetError(f"secure channel: cannot send {msg_type.name} before session keys are installed")
            wire_len = payload_len + (prot.overhead if sealed else 0)
            if not 0 <= payload_len or wire_len > MAX_BODY:
                raise ValueError(f"body of {wire_len} bytes exceeds {MAX_BODY}")
            header = FrameHeader(msg_type, self.role.send_direction, self.session_id, self._next_seq,
                                 _now_ms(), wire_len, flags)
            body = build(header)
            if len(body) != payload_len:
                raise ValueError(f"body is {len(body)} bytes, header says {payload_len}")
            if sealed:
                body = prot.seal(header, body)
            self.conn.send(header.pack() + body, policy=policy, timeout=timeout)
            self._next_seq += 1
        self.stats.messages_sent += 1
        return header

    def receive(self, timeout: Optional[float] = None) -> Optional[Message]:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._inbox_cond:
            while not self._inbox:
                if self._dispatch_done.is_set():
                    raise ChannelClosedError(self.close_reason)
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return None
                self._inbox_cond.wait(0.1 if remaining is None else min(remaining, 0.1))
            msg = self._inbox.popleft()
            self._inbox_cond.notify_all()
            return msg

    @property
    def close_reason(self) -> str:
        if self.stats.bye_received:
            return f"peer said BYE ({self.stats.bye_reason})"
        return self.conn.close_reason or "channel closed"

    def close(self, reason: str = "bye", linger: float = 2.0) -> None:
        if self.conn.is_open:
            try:
                self.send(MsgType.BYE, reason.encode("utf-8")[:200], timeout=1.0)
            except (NetError, ValueError):
                pass
        self.conn.close(graceful=True, linger=linger)
        self._stop.set()
        current = threading.current_thread()
        for t in self._threads:
            if t is not current:
                t.join(timeout=3.0)

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------ internals
    def _dispatch_loop(self) -> None:
        try:
            while True:
                try:
                    frame = self.conn.recv(timeout=0.05)
                except ConnectionClosedError:
                    return
                if self._protector is not None and self._pending:
                    self._drain_pending()
                if frame is None:
                    if self._stop.is_set():
                        return
                    continue
                parsed = self._parse(frame)
                if parsed is None:
                    continue
                header, body = parsed
                if self._protector is None:
                    if self.secure and header.msg_type not in CLEAR_TYPES + (MsgType.BYE,):
                        self._hold(header, body)
                        continue
                    if self._accept_seq(header):
                        self._handle(header, body)
                else:
                    self._process_protected(header, body)
        finally:
            self._dispatch_done.set()
            with self._inbox_cond:
                self._inbox_cond.notify_all()

    def _parse(self, frame: bytes) -> Optional[tuple[FrameHeader, bytes]]:
        try:
            header = FrameHeader.unpack(frame[:HEADER_SIZE])
            body = frame[HEADER_SIZE:]
            if header.payload_len != len(body):
                raise HeaderError(f"payload_len {header.payload_len} != body {len(body)}")
        except HeaderError as exc:
            self.stats.header_errors += 1
            log.warning("%s: dropped frame with bad header: %s", self.conn.name, exc)
            if self.stats.header_errors > self._max_header_errors:
                self.conn.abort("too many malformed headers")
            return None
        if header.direction is not self.role.expected_direction:
            self.stats.direction_errors += 1
            return None
        if self._session_locked and header.session_id != self.session_id:
            self.stats.session_rejects += 1
            return None
        return header, body

    def _accept_seq(self, header: FrameHeader) -> bool:
        if header.seq <= self._last_rx_seq:
            self.stats.seq_rejects += 1  # replayed or reordered
            return False
        if header.seq > self._last_rx_seq + 1:
            self.stats.seq_gaps += header.seq - self._last_rx_seq - 1
        self._last_rx_seq = header.seq
        self.stats.messages_received += 1
        return True

    def _hold(self, header: FrameHeader, body: bytes) -> None:
        if len(self._pending) >= self._max_pending:
            self.stats.pending_dropped += 1
            return
        self._pending.append((header, body))

    def _drain_pending(self) -> None:
        while self._pending:
            header, body = self._pending.popleft()
            self._process_protected(header, body)

    def _process_protected(self, header: FrameHeader, body: bytes) -> None:
        if header.msg_type in CLEAR_TYPES:
            self.stats.unexpected_clear += 1
            return
        try:
            plaintext = self._protector.open(header, body)  # verify FIRST
        except Exception:
            self._auth_failure()
            return
        if self._accept_seq(header):  # replay check only on authenticated frames
            self._handle(header, plaintext)

    def _auth_failure(self) -> None:
        self.stats.auth_failures += 1
        now = time.monotonic()
        self._auth_fail_times.append(now)
        while self._auth_fail_times and now - self._auth_fail_times[0] > self._auth_window:
            self._auth_fail_times.popleft()
        if len(self._auth_fail_times) > self._max_auth_failures:
            self.conn.abort(f"too many authentication failures ({len(self._auth_fail_times)} in {self._auth_window:g} s)")

    def _handle(self, header: FrameHeader, body: bytes) -> None:
        t = header.msg_type
        if t is MsgType.PING:
            try:  # control traffic must never evict queued audio: wait briefly, else skip this PONG
                self.send(MsgType.PONG, body, policy="block", timeout=0.2)
            except (NetError, ValueError):
                pass
        elif t is MsgType.PONG:
            self._on_pong(body)
        elif t is MsgType.BYE:
            self.stats.bye_received = True
            self.stats.bye_reason = body.decode("utf-8", "replace")[:200]
        else:
            self._enqueue(Message(header, body))

    def _enqueue(self, msg: Message) -> None:
        with self._inbox_cond:
            while len(self._inbox) >= self._inbox_max and not self._stop.is_set():
                self._inbox_cond.wait(0.1)
            self._inbox.append(msg)
            self._inbox_cond.notify_all()

    def _ping_loop(self) -> None:
        while not self._stop.wait(self._ping_interval):
            if not self.conn.is_open:
                return
            if self.secure and self._protector is None:
                continue  # in secure mode, pings start only once frames can be protected
            try:  # block briefly instead of drop_oldest: a PING must never evict queued audio
                self.send(MsgType.PING, _PING.pack(time.perf_counter_ns()), policy="block", timeout=0.2)
                self.stats.pings_sent += 1
            except SendQueueFull:
                continue
            except (NetError, ValueError):
                return

    def _on_pong(self, body: bytes) -> None:
        if len(body) != _PING.size:
            return
        (sent_ns,) = _PING.unpack(body)
        rtt = (time.perf_counter_ns() - sent_ns) / 1e6
        if rtt < 0:
            return
        self.stats.pongs_received += 1
        self._rtt_count += 1
        self.stats.last_rtt_ms = rtt
        prev = self.stats.avg_rtt_ms or 0.0
        self.stats.avg_rtt_ms = prev + (rtt - prev) / self._rtt_count

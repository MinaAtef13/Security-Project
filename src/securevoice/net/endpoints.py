"""Opening connections: Listener (bind/listen/accept) and connect() with retries."""

from __future__ import annotations

import ipaddress
import logging
import re
import select
import socket
import threading
import time
from typing import Optional, Sequence

from .connection import Connection
from .errors import NetError

log = logging.getLogger("securevoice.net")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def validate_host(host: str) -> str:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    host = host.strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not _HOSTNAME.match(host):
            raise ValueError(f"invalid host name {host!r}") from None
        return host
    if ip.version != 4:
        raise ValueError("only IPv4 addresses are supported")
    return host


def validate_port(port: int, allow_zero: bool = False) -> int:
    if not isinstance(port, int) or isinstance(port, bool):
        raise ValueError("port must be an int")
    low = 0 if allow_zero else 1
    if not low <= port <= 65535:
        raise ValueError(f"port must be in {low}..65535")
    return port


def configure_socket(sock: socket.socket) -> None:
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # do not delay small audio frames
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)


class Listener:
    """Binds host:port and accepts TCP connections (one active link per role)."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, backlog: int = 4, poll_interval: float = 0.1) -> None:
        validate_host(host)
        validate_port(port, allow_zero=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows: nobody else may bind this port
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((host, port))
            sock.listen(backlog)
        except OSError as exc:
            sock.close()
            raise NetError(f"cannot listen on {host}:{port}: {exc}") from exc
        self._sock = sock
        self._poll = poll_interval
        self.address: tuple[str, int] = sock.getsockname()
        self.rejected = 0
        self._closed = False
        self._lock = threading.Lock()
        log.info("listening on %s:%d", *self.address)

    @property
    def port(self) -> int:
        return self.address[1]

    def accept(self, timeout: Optional[float] = None, stop_event: Optional[threading.Event] = None,
               **conn_kwargs) -> Optional[Connection]:
        """Wait for one connection; returns a started Connection or None on timeout/stop."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while not self._closed and (stop_event is None or not stop_event.is_set()):
            wait = self._poll if deadline is None else min(self._poll, deadline - time.monotonic())
            if wait <= 0:
                return None
            try:
                ready, _, _ = select.select([self._sock], [], [], wait)
            except (OSError, ValueError):
                return None
            if not ready:
                continue
            try:
                conn_sock, addr = self._sock.accept()
            except OSError:
                continue
            configure_socket(conn_sock)
            log.info("accepted connection from %s:%d", *addr)
            return Connection(conn_sock, **conn_kwargs).start()
        return None

    def reject_extra_connections(self, until: threading.Event) -> threading.Thread:
        """Background thread: accept and immediately close extra clients until `until` is set."""
        def run() -> None:
            while not until.is_set() and not self._closed:
                try:
                    ready, _, _ = select.select([self._sock], [], [], self._poll)
                    if ready:
                        extra, addr = self._sock.accept()
                        extra.close()
                        self.rejected += 1
                        log.warning("rejected extra connection from %s:%d (link busy)", *addr)
                except (OSError, ValueError):
                    return
        t = threading.Thread(target=run, name="sv-listener-rejector", daemon=True)
        t.start()
        return t

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def connect(
    host: str,
    port: int,
    *,
    timeout: float = 5.0,
    retries: int = 0,
    backoff: Sequence[float] = (1.0, 2.0, 4.0),
    max_backoff: float = 10.0,
    stop_event: Optional[threading.Event] = None,
    **conn_kwargs,
) -> Connection:
    """Connect with optional retries (delays from `backoff`, capped at max_backoff)."""
    validate_host(host)
    validate_port(port)
    if timeout <= 0 or retries < 0:
        raise ValueError("timeout must be > 0 and retries >= 0")
    attempts = retries + 1
    last: Optional[BaseException] = None
    for i in range(attempts):
        if stop_event is not None and stop_event.is_set():
            break
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as exc:
            last = exc
            log.info("connect %s:%d attempt %d/%d failed: %s", host, port, i + 1, attempts, exc)
            if i < attempts - 1:
                delay = min(backoff[min(i, len(backoff) - 1)], max_backoff) if backoff else 0.0
                if stop_event is not None:
                    if stop_event.wait(delay):
                        break
                else:
                    time.sleep(delay)
            continue
        configure_socket(sock)
        return Connection(sock, **conn_kwargs).start()
    raise NetError(f"could not connect to {host}:{port} after {attempts} attempt(s): {last}")

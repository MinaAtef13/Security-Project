"""NT-03..NT-09: Connection/Listener over real localhost TCP sockets."""

import socket
import struct
import threading
import time

import pytest

from netutil import alive_threads, connected_pair, prefixed, raw_client_to, wait_until
from securevoice.net import (
    ConnectionClosedError,
    ConnStatus,
    Listener,
    NetError,
    SendQueueFull,
    connect,
    validate_host,
    validate_port,
)
from securevoice.net.connection import Connection


def frame(i: int) -> bytes:
    return i.to_bytes(8, "big") * 5  # 40 bytes


def test_nt03_full_duplex_concurrent_2000_each_way():
    """NT-03 — Full-duplex TCP: 2000 frames each way concurrently

    Expected: Both sides receive 0..1999 in order; frame and byte counters match"""
    srv, cli = connected_pair(idle_timeout=None)
    n = 2000
    received = {"srv": [], "cli": []}

    def sender(conn):
        for i in range(n):
            conn.send(frame(i), timeout=5)

    def receiver(conn, key):
        while len(received[key]) < n:
            f = conn.recv(timeout=5)
            assert f is not None
            received[key].append(int.from_bytes(f[:8], "big"))

    threads = [threading.Thread(target=sender, args=(srv,)), threading.Thread(target=sender, args=(cli,)),
               threading.Thread(target=receiver, args=(srv, "srv")), threading.Thread(target=receiver, args=(cli, "cli"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert received["srv"] == list(range(n)) and received["cli"] == list(range(n))
    assert wait_until(lambda: srv.stats.frames_sent == n and cli.stats.frames_sent == n)
    assert srv.stats.frames_received == cli.stats.frames_received == n
    assert srv.stats.bytes_sent == cli.stats.bytes_received == n * 44
    cli.close()
    srv.close()


def test_nt04_partial_and_coalesced_input_over_socket():
    """NT-04 — Partial and coalesced TCP writes are re-framed

    Expected: 51 frames received exactly; then CLOSED with 'peer closed the connection'"""
    with Listener("127.0.0.1", 0) as lst:
        raw = raw_client_to(lst)
        conn = lst.accept(timeout=5, idle_timeout=None)
        for b in prefixed(frame(0)):  # one frame, one byte per send
            raw.sendall(bytes([b]))
            time.sleep(0.001)
        raw.sendall(b"".join(prefixed(frame(i)) for i in range(1, 51)))  # 50 frames in one write
        got = [conn.recv(timeout=5) for _ in range(51)]
        assert got == [frame(i) for i in range(51)]
        raw.close()
        assert wait_until(lambda: conn.status is ConnStatus.CLOSED)
        assert conn.close_reason == "peer closed the connection"
        conn.close()


def test_nt05_oversized_length_prefix_fails_connection():
    """NT-05 — Oversized length prefix fails the connection

    Expected: FAILED with 'exceeds limit'; protocol_errors=1; recv raises; threads stop"""
    with Listener("127.0.0.1", 0) as lst:
        raw = raw_client_to(lst)
        conn = lst.accept(timeout=5, idle_timeout=None)
        raw.sendall(struct.pack(">I", 1_000_000))
        assert wait_until(lambda: conn.status is ConnStatus.FAILED)
        assert "exceeds limit" in conn.close_reason and conn.stats.protocol_errors == 1
        with pytest.raises(ConnectionClosedError):
            conn.recv(timeout=0.1)
        assert wait_until(lambda: alive_threads(f"sv-{conn.name}-") == [])
        raw.close()


def test_nt06_peer_disconnects_mid_frame_and_reset():
    """NT-06a — Peer disconnect mid-frame and connection reset

    Expected: FAILED with 'mid-frame'; reset reported as reset/closed; no threads left"""
    with Listener("127.0.0.1", 0) as lst:
        raw = raw_client_to(lst)
        conn = lst.accept(timeout=5, idle_timeout=None)
        raw.sendall(prefixed(frame(1))[:20])
        raw.close()
        assert wait_until(lambda: conn.status is ConnStatus.FAILED)
        assert "mid-frame" in conn.close_reason

        raw2 = raw_client_to(lst)
        conn2 = lst.accept(timeout=5, idle_timeout=None)
        raw2.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
        raw2.close()  # abortive close -> RST
        assert wait_until(lambda: conn2.status in (ConnStatus.FAILED, ConnStatus.CLOSED))
        assert conn2.close_reason in ("connection reset by peer", "peer closed the connection") \
            or conn2.close_reason.startswith("receive failed")
        assert wait_until(lambda: alive_threads(f"sv-{conn.name}-") == [] == alive_threads(f"sv-{conn2.name}-"))


def test_nt06_send_after_peer_close_raises():
    """NT-06b — Send after the peer closed raises

    Expected: ConnectionClosedError"""
    srv, cli = connected_pair(idle_timeout=None)
    cli.close()
    assert wait_until(lambda: srv.status is ConnStatus.CLOSED)
    with pytest.raises(ConnectionClosedError):
        srv.send(frame(1))


def test_nt07_idle_timeout():
    """NT-07a — Idle timeout fails a silent connection

    Expected: FAILED within 3 s with reason starting 'idle timeout'"""
    with Listener("127.0.0.1", 0) as lst:
        raw = raw_client_to(lst)
        conn = lst.accept(timeout=5, idle_timeout=0.3)
        assert wait_until(lambda: conn.status is ConnStatus.FAILED, timeout=3)
        assert conn.close_reason.startswith("idle timeout")
        raw.close()


def test_nt07_accept_timeout_and_connect_refused():
    """NT-07b — Accept timeout and refused connect with retries

    Expected: NetError after 3 attempts within 10 s; accept(timeout) returns None within 2 s"""
    with Listener("127.0.0.1", 0) as lst:
        t0 = time.monotonic()
        assert lst.accept(timeout=0.2) is None
        assert time.monotonic() - t0 < 2
        port = lst.port
    t0 = time.monotonic()
    with pytest.raises(NetError, match="after 3 attempt"):
        connect("127.0.0.1", port, timeout=1, retries=2, backoff=(0.05,))
    assert time.monotonic() - t0 < 10


def test_nt07_send_queue_full_policies():
    """NT-07c — Send-queue full policies

    Expected: 'raise' raises SendQueueFull; drop_oldest counts 1 drop; bad policy raises ValueError; send after close raises"""
    a, b = socket.socketpair()
    conn = Connection(a, send_queue_size=2, idle_timeout=None)  # threads not started: queue never drains
    conn.send(frame(1))
    conn.send(frame(2))
    with pytest.raises(SendQueueFull):
        conn.send(frame(3), timeout=0.1)
    conn.send(frame(4), policy="drop_oldest")
    assert conn.stats.send_dropped == 1
    with pytest.raises(ValueError):
        conn.send(frame(5), policy="whatever")
    conn.close(graceful=False)
    b.close()
    with pytest.raises(ConnectionClosedError):
        conn.send(frame(6))


def test_nt08_graceful_close_is_idempotent_and_releases_resources():
    """NT-08a — Graceful close delivers queued data, is idempotent and frees resources

    Expected: Queued frame delivered; both CLOSED; sockets closed; no threads left"""
    srv, cli = connected_pair(idle_timeout=None)
    cli.send(frame(9))
    cli.close()
    assert srv.recv(timeout=5) == frame(9)  # queued data delivered before the close
    assert wait_until(lambda: srv.status is ConnStatus.CLOSED)
    cli.close()
    srv.close()
    srv.close()
    assert cli.status is ConnStatus.CLOSED and cli.close_reason == "closed locally"
    assert cli._sock.fileno() == -1 and srv._sock.fileno() == -1
    assert wait_until(lambda: alive_threads(f"sv-{cli.name}-") == [] == alive_threads(f"sv-{srv.name}-"))


def test_nt09_input_validation_and_port_in_use():
    """NT-09a — Host/port validation and port already in use

    Expected: Valid values accepted; invalid raise ValueError; second listener raises NetError('cannot listen')"""
    for bad in ("", "bad host!", "::1", 123):
        with pytest.raises(ValueError):
            validate_host(bad)
    assert validate_host("lab-pc.local") == "lab-pc.local"
    for bad in (0, 65536, -1, "80", True):
        with pytest.raises(ValueError):
            validate_port(bad)
    assert validate_port(0, allow_zero=True) == 0
    with Listener("127.0.0.1", 0) as lst:
        with pytest.raises(NetError, match="cannot listen"):
            Listener("127.0.0.1", lst.port)


def test_nt09_extra_connections_rejected_while_busy():
    """NT-09b — Extra connections rejected while a session is active

    Expected: Extra client is closed by the listener; rejected counter = 1"""
    with Listener("127.0.0.1", 0) as lst:
        first = raw_client_to(lst)
        conn = lst.accept(timeout=5, idle_timeout=None)
        stop = threading.Event()
        lst.reject_extra_connections(stop)
        extra = raw_client_to(lst)
        extra.settimeout(3)
        assert extra.recv(10) == b""  # closed by the listener
        assert wait_until(lambda: lst.rejected == 1)
        stop.set()
        extra.close()
        first.close()
        conn.close()

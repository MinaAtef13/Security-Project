"""Shared helpers for network tests (localhost only, ephemeral ports)."""

from __future__ import annotations

import socket
import struct
import threading
import time

from securevoice.net import Listener, MessageChannel, Role, connect
from securevoice.protocol.header import Direction, FrameHeader, MsgType


def connected_pair(**conn_kwargs):
    """(server_conn, client_conn) over 127.0.0.1 with an ephemeral port."""
    listener = Listener("127.0.0.1", 0)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("srv", listener.accept(timeout=5, **conn_kwargs)))
    t.start()
    client = connect("127.0.0.1", listener.port, timeout=5, **conn_kwargs)
    t.join(5)
    listener.close()
    return box["srv"], client


def channel_pair(ping_interval=None, **conn_kwargs):
    """(destination_channel, source_channel), started."""
    srv, cli = connected_pair(**conn_kwargs)
    dest = MessageChannel(srv, Role.DESTINATION, ping_interval=ping_interval).start()
    src = MessageChannel(cli, Role.SOURCE, ping_interval=ping_interval).start()
    return dest, src


def raw_client_to(listener: Listener) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", listener.port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def prefixed(frame: bytes) -> bytes:
    return struct.pack(">I", len(frame)) + frame


def header_frame(seq: int, body: bytes = b"", msg_type=MsgType.AUDIO, direction=Direction.S2D,
                 session_id: bytes = bytes(8)) -> bytes:
    return FrameHeader(msg_type, direction, session_id, seq, 0, len(body)).pack() + body


def wait_until(pred, timeout=5.0, interval=0.01) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return pred()


def alive_threads(prefix: str) -> list[str]:
    return [t.name for t in threading.enumerate() if t.name.startswith(prefix) and t.is_alive()]


class FrameProxy:
    """TEST-ONLY man-in-the-middle forwarder on 127.0.0.1 (no keys).

    client -> proxy (listens) -> upstream listener. Frames are parsed with the
    real length-prefix decoder; hook(direction, index, frame) returns the list
    of frames to forward (empty = drop, modified = tamper, several = replay/inject).
    direction is "c2u" (client to upstream) or "u2c".
    """

    def __init__(self, upstream_port: int, hook=None):
        from securevoice.protocol.framing import FrameDecoder  # local import keeps helpers light
        self._decoder_cls = FrameDecoder
        self.hook = hook or (lambda d, i, f: [f])
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(1)
        self.port = self._srv.getsockname()[1]
        self._upstream_port = upstream_port
        self.forwarded = {"c2u": 0, "u2c": 0}
        self._threads = []
        t = threading.Thread(target=self._run, daemon=True)
        t.start()
        self._threads.append(t)

    def _run(self):
        try:
            client, _ = self._srv.accept()
        except OSError:
            return
        upstream = socket.create_connection(("127.0.0.1", self._upstream_port), timeout=5)
        for s in (client, upstream):
            s.settimeout(None)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for direction, a, b in (("c2u", client, upstream), ("u2c", upstream, client)):
            t = threading.Thread(target=self._pump, args=(direction, a, b), daemon=True)
            t.start()
            self._threads.append(t)

    def _pump(self, direction, src, dst):
        dec = self._decoder_cls(max_frame=1 << 20, min_frame=1)
        index = 0
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                for frame in dec.feed(data):
                    for out in self.hook(direction, index, frame):
                        dst.sendall(prefixed(out))
                        self.forwarded[direction] += 1
                    index += 1
        except OSError:
            pass
        finally:
            for s in (dst,):
                try:
                    s.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

    def close(self):
        try:
            self._srv.close()
        except OSError:
            pass

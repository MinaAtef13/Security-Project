"""NT-08/NT-10 and channel rules: headers, seq/replay, session, PING/PONG, BYE, handshake."""

import threading

import pytest

from netutil import alive_threads, channel_pair, header_frame, prefixed, raw_client_to, wait_until
from securevoice.net import (
    ChannelClosedError,
    ConnStatus,
    HandshakeError,
    Listener,
    MessageChannel,
    ParameterHandshake,
    Role,
)
from securevoice.protocol.header import Direction, MsgType

PARAMS = {"proto": 1, "rate": 16000, "channels": 1, "chunk_ms": 20, "codec": "test"}


def test_nt10_handshake_agrees_and_locks_session():
    """NT-10a — Parameter handshake agrees and locks the session id

    Expected: Both sides share the same non-zero session_id; a message sent afterwards arrives intact"""
    dest, src = channel_pair()
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("d", ParameterHandshake(PARAMS).perform(dest)))
    t.start()
    ctx_src = ParameterHandshake(PARAMS).perform(src)
    t.join(5)
    assert ctx_src.session_id == out["d"].session_id == src.session_id == dest.session_id != bytes(8)
    h = src.send(MsgType.AUDIO, b"x" * 10)
    msg = dest.receive(timeout=5)
    assert msg.header == h and msg.body == b"x" * 10
    src.close()
    dest.close()


def test_nt10_handshake_mismatch_detected_on_both_sides():
    """NT-10b — Audio parameter mismatch detected on both sides

    Expected: Both sides report the rate mismatch (16000 vs 8000)"""
    dest, src = channel_pair()
    errors = {}

    def run(ch, params, key):
        try:
            ParameterHandshake(params, timeout=5).perform(ch)
        except HandshakeError as exc:
            errors[key] = str(exc)

    t = threading.Thread(target=run, args=(dest, dict(PARAMS, rate=8000), "dest"))
    t.start()
    run(src, PARAMS, "src")
    t.join(5)
    assert "rate=(16000, 8000)" in errors["src"] and "rate=(8000, 16000)" in errors["dest"]
    src.close()
    dest.close()


def test_nt13_seq_replay_session_and_header_rules():
    """NT-13 — Channel sequence, replay, session-id and header rules

    Expected: Only a, b, c, h delivered; counters seq_rejects=2, gaps=7, session_rejects=1, direction_errors=1, header_errors=2"""
    with Listener("127.0.0.1", 0) as lst:
        raw = raw_client_to(lst)
        conn = lst.accept(timeout=5, idle_timeout=None)
        dest = MessageChannel(conn, Role.DESTINATION, ping_interval=None).start()
        dest.lock_session(b"SESSION1")
        sid = b"SESSION1"
        frames = [
            header_frame(0, b"a", session_id=sid),
            header_frame(1, b"b", session_id=sid),
            header_frame(1, b"replay", session_id=sid),        # replay -> rejected
            header_frame(5, b"c", session_id=sid),             # gap of 3 -> accepted, counted
            header_frame(3, b"late", session_id=sid),          # reordered -> rejected
            header_frame(6, b"d", session_id=b"OTHERSID"),     # wrong session
            header_frame(7, b"e", session_id=sid, direction=Direction.D2S),  # wrong direction
            b"XX" + header_frame(8, b"f", session_id=sid)[2:],  # bad magic
            header_frame(9, b"g", session_id=sid)[:-1] + b"gg",  # body longer than payload_len
            header_frame(10, b"h", session_id=sid),
        ]
        raw.sendall(b"".join(prefixed(f) for f in frames))
        bodies = [dest.receive(timeout=5).body for _ in range(4)]
        assert bodies == [b"a", b"b", b"c", b"h"]
        s = dest.stats
        # gaps: 2..4 missing before seq 5, then 6..9 never accepted before seq 10 -> 3 + 4
        assert (s.seq_rejects, s.seq_gaps, s.session_rejects, s.direction_errors, s.header_errors) == (2, 7, 1, 1, 2)
        raw.close()
        dest.close()


def test_nt14_ping_pong_rtt_and_keepalive():
    """NT-14 — PING/PONG keep-alive and RTT measurement

    Expected: At least 3 PONGs each way; average RTT between 0 and 1000 ms"""
    dest, src = channel_pair(ping_interval=0.05)
    assert wait_until(lambda: src.stats.pongs_received >= 3 and dest.stats.pongs_received >= 3)
    assert 0 <= src.stats.avg_rtt_ms < 1000
    src.close()
    dest.close()


def test_nt08_bye_closes_both_sides_cleanly():
    """NT-08b — BYE closes both sides cleanly

    Expected: Peer sees BYE with its reason and CLOSED status; sending afterwards raises ChannelClosedError; no threads left"""
    dest, src = channel_pair(ping_interval=0.05)
    src.close("test finished")
    assert wait_until(lambda: dest.stats.bye_received and dest.conn.status is ConnStatus.CLOSED)
    assert dest.stats.bye_reason == "test finished"
    with pytest.raises(ChannelClosedError, match="BYE"):
        dest.receive(timeout=1)
    dest.close()
    dest.close()
    for ch in (src, dest):
        assert wait_until(lambda: alive_threads(f"sv-{ch.conn.name}-") == [])


def test_nt15_control_messages_never_evict_queued_audio():
    """NT-15 — Control messages never evict queued audio

    Expected: send_dropped = 0; both queued frames remain

    Regression (found in Phase 4): PONG/PING used drop_oldest and could evict queued AUDIO frames."""
    import socket as _socket
    from securevoice.net.connection import Connection
    a, b = _socket.socketpair()
    conn = Connection(a, send_queue_size=2, idle_timeout=None)  # threads not started: queue never drains
    ch = MessageChannel(conn, Role.SOURCE, ping_interval=None)
    ch.send(MsgType.AUDIO, b"1" * 40)
    ch.send(MsgType.AUDIO, b"2" * 40)
    ping = FrameHeaderFactory.make(MsgType.PING, Direction.D2S, 0, b"\x00" * 8)
    ch._handle(ping, b"\x00" * 8)  # tries to answer with a PONG into the full queue
    assert conn.stats.send_dropped == 0 and len(conn._send_q) == 2
    conn.close(graceful=False)
    b.close()


class FrameHeaderFactory:
    @staticmethod
    def make(msg_type, direction, seq, body):
        from securevoice.protocol.header import FrameHeader
        return FrameHeader(msg_type, direction, bytes(8), seq, 0, len(body))


def test_nt16_rejects_wrong_body_length_from_codec():
    """NT-16 — Channel rejects a codec body whose length disagrees with the header

    Expected: ValueError('header says ...')"""
    dest, src = channel_pair()
    with pytest.raises(ValueError, match="header says"):
        src.send_built(MsgType.AUDIO, 10, lambda h: b"short")
    src.close()
    dest.close()

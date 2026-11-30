"""SEC-01..SEC-15: authenticated handshake, AES-GCM channel and secure VoiceLink on localhost
(including nonce uniqueness on the wire, cross-session replay and reconnect after interruption)."""

import dataclasses
import json
import os
import random
import threading

import pytest

from netutil import FrameProxy, alive_threads, wait_until
from securevoice.app.secure_session import SecureHandshake, codec_for_role
from securevoice.app.voice_link import InsecureModeError, VoiceLink
from securevoice.audio import AudioFormat, MemorySink, MemorySource
from securevoice.audio import synthetic as syn
from securevoice.crypto.aead import make_nonce
from securevoice.crypto.keys import NONCE_PREFIX, ClassicalParams, KeyBundle, generate_bundle
from securevoice.net import HandshakeError, Listener, MessageChannel, NetError, ParameterHandshake, Role, connect
from securevoice.net.channel import CLEAR_TYPES
from securevoice.protocol.header import HEADER_SIZE, Direction, FrameHeader, MsgType
from securevoice.testing.insecure_plaintext import InsecurePlaintextCodec
from securevoice.version import version_string

FMT = AudioFormat()


def secure_pair(hook=None, ping_interval=None):
    """(destination, source) secure channels on 127.0.0.1, optionally through a FrameProxy."""
    lst = Listener("127.0.0.1", 0)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("c", lst.accept(timeout=5, idle_timeout=None)))
    t.start()
    proxy = FrameProxy(lst.port, hook) if hook else None
    cli = connect("127.0.0.1", proxy.port if proxy else lst.port, timeout=5, idle_timeout=None)
    t.join(5)
    lst.close()
    dest = MessageChannel(box["c"], Role.DESTINATION, secure=True, ping_interval=ping_interval).start()
    src = MessageChannel(cli, Role.SOURCE, secure=True, ping_interval=ping_interval).start()
    return dest, src, proxy


def handshake(dest, src, bundle_d, bundle_s, fmt=FMT, timeout=5):
    result = {}

    def run(ch, bundle, key):
        try:
            result[key] = SecureHandshake(bundle, fmt.sample_rate, fmt.channels, fmt.chunk_ms, timeout).perform(ch)
        except HandshakeError as exc:
            result[key] = exc

    t = threading.Thread(target=run, args=(dest, bundle_d, "dest"))
    t.start()
    run(src, bundle_s, "src")
    t.join(timeout + 5)
    return result["dest"], result["src"]


def close_all(*chans):
    for c in chans:
        c.close()


def test_sec01_handshake_and_full_duplex_audio_byte_exact():
    """SEC-01 — Secure handshake and full-duplex encrypted audio byte-exact

    Expected: Same session id, both confirmed; both directions byte-exact; encrypted PING/PONG; 0 auth failures and decode errors"""
    b = generate_bundle()
    dest, src, _ = secure_pair(ping_interval=0.2)
    cd, cs = handshake(dest, src, b, b)
    assert cd.session_id == cs.session_id and dest.confirmed and src.confirmed
    up, down = syn.speech_like(5), syn.chirp(300, 3400, 3)
    sd, ss = MemorySink(FMT), MemorySink(FMT)
    a = VoiceLink(src, codec_for_role(b, Role.SOURCE), MemorySource(up, FMT), ss, send_policy="block").start()
    d = VoiceLink(dest, codec_for_role(b, Role.DESTINATION), MemorySource(down, FMT), sd, send_policy="block").start()
    assert a.wait_finished(20) and d.wait_finished(20)
    assert wait_until(lambda: src.stats.pongs_received > 0)  # encrypted PING/PONG work too
    close_all(src, dest)
    a.close()
    d.close()
    assert sd.data == up and ss.data == down
    assert src.stats.auth_failures == dest.stats.auth_failures == 0
    assert a.stats.decode_errors == d.stats.decode_errors == 0


def test_sec02_wrong_aes_key_detected_before_audio():
    """SEC-02 — Wrong AES key detected before any audio

    Expected: Neither side confirmed; HandshakeError 'did not authenticate'"""
    b1 = generate_bundle()
    b2 = KeyBundle(os.urandom(32), b1.s2d, b1.d2s)  # same classical params, different AES master
    dest, src, _ = secure_pair()
    rd, rs = handshake(dest, src, b1, b2)
    for r in (rd, rs):
        assert isinstance(r, HandshakeError) and "did not authenticate" in str(r)
    assert not dest.confirmed and not src.confirmed
    close_all(src, dest)


def test_sec03_classical_parameter_mismatch_detected():
    """SEC-03 — Mismatched classical configuration detected

    Expected: Neither side confirmed; HandshakeError 'classical parameter mismatch'"""
    b1 = KeyBundle(os.urandom(32), ClassicalParams(7, 3, "SECUREVOICE"), ClassicalParams(11, 5, "LAB"))
    b2 = KeyBundle(b1.master_key, ClassicalParams(7, 4, "SECUREVOICE"), b1.d2s)  # same AES key, b differs
    dest, src, _ = secure_pair()
    rd, rs = handshake(dest, src, b1, b2)
    for r in (rd, rs):
        assert isinstance(r, HandshakeError) and "classical parameter mismatch" in str(r)
    assert not dest.confirmed and not src.confirmed
    close_all(src, dest)


def test_sec04_audio_format_mismatch():
    """SEC-04 — Audio format mismatch detected in the handshake

    Expected: HandshakeError mentioning 'rate=' on both sides"""
    b = generate_bundle()
    dest, src, _ = secure_pair()
    rd, rs = handshake(dest, src, b, b, fmt=AudioFormat(16000, 1, 20))
    close_all(src, dest)
    dest, src, _ = secure_pair()
    res = {}
    t = threading.Thread(target=lambda: res.setdefault("d", _try(SecureHandshake(b, 8000, 1, 20).perform, dest)))
    t.start()
    res["s"] = _try(SecureHandshake(b, 16000, 1, 20).perform, src)
    t.join(10)
    assert all(isinstance(r, HandshakeError) and "rate=" in str(r) for r in res.values())
    close_all(src, dest)


def _try(fn, *a):
    try:
        return fn(*a)
    except HandshakeError as exc:
        return exc


def test_sec05_plaintext_peer_cannot_talk_to_secure_peer():
    """SEC-05 — A plaintext peer cannot talk to a secure peer

    Expected: HandshakeError 'mismatch' on both sides"""
    b = generate_bundle()
    lst = Listener("127.0.0.1", 0)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("c", lst.accept(timeout=5, idle_timeout=None)))
    t.start()
    cli = connect("127.0.0.1", lst.port, idle_timeout=None)
    t.join(5)
    lst.close()
    dest = MessageChannel(box["c"], Role.DESTINATION, secure=True, ping_interval=None).start()
    src = MessageChannel(cli, Role.SOURCE, ping_interval=None).start()  # plaintext harness side
    res = {}
    t = threading.Thread(target=lambda: res.setdefault("d", _try(SecureHandshake(b, 16000, 1, 20).perform, dest)))
    t.start()
    params = {"proto": 1, "rate": 16000, "channels": 1, "chunk_ms": 20, "codec": "insecure-plaintext"}
    res["s"] = _try(ParameterHandshake(params).perform, src)
    t.join(10)
    assert all(isinstance(r, HandshakeError) and "mismatch" in str(r) for r in res.values())
    close_all(src, dest)


def test_sec06_relay_tampering_with_handshake_salt_is_detected():
    """SEC-06 — Relay changing a handshake salt is detected

    Expected: HandshakeError 'did not authenticate'"""
    def hook(direction, index, frame):
        h = FrameHeader.unpack(frame[:HEADER_SIZE])
        if h.msg_type is MsgType.HELLO:
            body = json.loads(frame[HEADER_SIZE:])
            body["salt"] = "00" * 16  # relay substitutes its own salt
            new = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            nh = FrameHeader(h.msg_type, h.direction, h.session_id, h.seq, h.send_time_ms, len(new))
            return [nh.pack() + new]
        return [frame]

    b = generate_bundle()
    dest, src, proxy = secure_pair(hook)
    rd, rs = handshake(dest, src, b, b)
    for r in (rd, rs):
        assert isinstance(r, HandshakeError) and "did not authenticate" in str(r)
    close_all(src, dest)
    proxy.close()


class SpyCodec:
    """Wraps the real codec and records which seq numbers reached decode()."""

    def __init__(self, inner):
        self.inner, self.decoded = inner, []
        self.name, self.insecure, self.requires_protection = inner.name, False, True

    def encoded_length(self, n):
        return self.inner.encoded_length(n)

    def encode(self, h, pcm):
        return self.inner.encode(h, pcm)

    def decode(self, h, body):
        self.decoded.append(h.seq)
        return self.inner.decode(h, body)


def test_sec07_to_sec11_mitm_tamper_replay_inject_forged_bye():
    """SEC-07..11 — Tamper, header change, replay, injection and forged BYE in one session

    Expected: 4 auth failures, 1 sequence reject, forged BYE ignored; only authentic audio released, once, in order

    One relay run: flip a body bit, alter an authenticated header field, replay a frame,
    inject a forged huge-seq frame and a forged plaintext BYE. All rejected; audio intact."""
    audio_seen = {"n": 0}
    injected = {}

    def hook(direction, index, frame):
        if direction != "c2u":
            return [frame]
        h = FrameHeader.unpack(frame[:HEADER_SIZE])
        if h.msg_type is not MsgType.AUDIO:
            return [frame]
        audio_seen["n"] += 1
        k = audio_seen["n"]
        if k == 3:  # SEC-07 bit flip in ciphertext
            f = bytearray(frame)
            f[HEADER_SIZE + 10] ^= 0x01
            return [bytes(f)]
        if k == 5:  # SEC-08 header (AAD) tamper: change send_time_ms
            f = bytearray(frame)
            f[24] ^= 0xFF
            return [bytes(f)]
        if k == 7:  # SEC-09 replay the same authentic frame twice
            return [frame, frame]
        if k == 9:  # SEC-10 forged frame with a huge seq (would block all later frames if unauthenticated)
            fh = FrameHeader(MsgType.AUDIO, h.direction, h.session_id, 2**40, 0, h.payload_len)
            injected["forged"] = True
            bye = FrameHeader(MsgType.BYE, h.direction, h.session_id, 2**41, 0, 5).pack() + b"fake!"  # SEC-11
            return [fh.pack() + random.Random(10).randbytes(h.payload_len), frame, bye]  # seeded forged body
        return [frame]

    b = generate_bundle()
    dest, src, proxy = secure_pair(hook)
    cd, cs = handshake(dest, src, b, b)
    assert not isinstance(cd, Exception) and not isinstance(cs, Exception)
    pcm = syn.speech_like(1)  # 50 chunks of 640 B
    chunks = [pcm[i:i + 640] for i in range(0, len(pcm), 640)]
    spy = SpyCodec(codec_for_role(b, Role.DESTINATION))
    sink = MemorySink(FMT)
    d = VoiceLink(dest, spy, None, sink).start()
    a = VoiceLink(src, codec_for_role(b, Role.SOURCE), MemorySource(pcm, FMT), None, send_policy="block").start()
    assert a.wait_finished(15) and d.wait_finished(15)
    s = dest.stats
    assert s.auth_failures == 4          # bit flip, header tamper, forged frame, forged BYE
    assert s.seq_rejects == 1            # the replayed (authentic) copy
    assert not s.bye_received            # forged BYE never accepted
    expected = b"".join(c for i, c in enumerate(chunks, start=1) if i not in (3, 5))
    assert sink.data == expected         # only authenticated audio released, once each, in order
    assert len(spy.decoded) == len(chunks) - 2 + 1  # +1: end-of-stream frame; tampered never decoded
    assert injected["forged"]
    close_all(src, dest)
    a.close()
    d.close()
    proxy.close()


def test_sec12_guards_no_plaintext_or_classical_only_operation():
    """SEC-12 — No plaintext or classical-only operation in normal mode

    Expected: Sending before keys raises NetError; classical-only and non-secure channels raise InsecureModeError; oversize HELLO raises HandshakeError"""
    b = generate_bundle()
    dest, src, _ = secure_pair()
    with pytest.raises(NetError, match="before session keys"):
        src.send(MsgType.AUDIO, b"x")  # secure channel refuses unprotected audio
    with pytest.raises(InsecureModeError, match="classical-only"):
        VoiceLink(src, codec_for_role(b, Role.SOURCE), MemorySource(bytes(640), FMT))  # not confirmed yet
    with pytest.raises(InsecureModeError, match="secure channel"):
        VoiceLink(src, InsecurePlaintextCodec(allow_insecure_plaintext=True), MemorySource(bytes(640), FMT))
    with pytest.raises(HandshakeError, match="exceeds"):
        SecureHandshake(b, 48000, 2, 20)  # 3840 B chunk -> 15376 B body > 8192
    close_all(src, dest)


def test_sec16_software_build_mismatch_refused():
    """SEC-16 — Endpoints running different software builds refuse to start a session

    Expected: Both sides raise HandshakeError 'software build mismatch' naming both builds; neither side is
    confirmed; the matching-build HELLO carries the local version string"""
    b = generate_bundle()
    dest, src, _ = secure_pair()
    result = {}
    hs_d = SecureHandshake(b, 16000, 1, 20, timeout=5)
    hs_s = SecureHandshake(b, 16000, 1, 20, timeout=5)
    hs_s._base["build"] = "0.0.0+000000000000"     # simulate an older package on the Source laptop

    def run(hs, ch, key):
        try:
            result[key] = hs.perform(ch)
        except HandshakeError as exc:
            result[key] = exc

    t = threading.Thread(target=run, args=(hs_d, dest, "d"))
    t.start()
    run(hs_s, src, "s")
    t.join(10)
    close_all(src, dest)
    for r in result.values():
        assert isinstance(r, HandshakeError) and "software build mismatch" in str(r)
        assert "0.0.0+000000000000" in str(r) and version_string() in str(r)
    assert not dest.confirmed and not src.confirmed and hs_d._base["build"] == version_string()


def run_secure_audio(hook, bundle, up, down=None, ping_interval=None):
    """Handshake + full-duplex VoiceLink through a FrameProxy; returns (dest, src, sinks, links)."""
    dest, src, proxy = secure_pair(hook, ping_interval=ping_interval)
    cd, cs = handshake(dest, src, bundle, bundle)
    assert not isinstance(cd, Exception) and not isinstance(cs, Exception), (cd, cs)
    sd, ss = MemorySink(FMT), MemorySink(FMT)
    a = VoiceLink(src, codec_for_role(bundle, Role.SOURCE), MemorySource(up, FMT), ss, send_policy="block").start()
    d = VoiceLink(dest, codec_for_role(bundle, Role.DESTINATION),
                  MemorySource(down, FMT) if down is not None else None, sd, send_policy="block").start()
    assert a.wait_finished(20) and d.wait_finished(20)
    return dest, src, proxy, sd, ss, a, d


def test_sec13_nonce_unique_within_key_scope_on_the_wire():
    """SEC-13 — Every AES-GCM nonce on the wire is unique within its key scope (one direction of one session)

    Expected: For each direction all sealed frames (CONFIRM, AUDIO, PING, PONG, BYE) carry strictly increasing,
    unique seq numbers, so nonce = prefix || seq never repeats; S2D and D2S use different prefixes and keys;
    header direction always matches the wire direction"""
    seen = {"c2u": [], "u2c": []}

    def hook(direction, index, frame):
        h = FrameHeader.unpack(frame[:HEADER_SIZE])
        if h.msg_type not in CLEAR_TYPES:  # every non-HELLO frame is AES-GCM sealed
            seen[direction].append((h.direction, h.seq, h.msg_type))
        return [frame]

    b = generate_bundle()
    up, down = syn.speech_like(2), syn.chirp(300, 3400, 2)
    dest, src, proxy, sd, ss, a, d = run_secure_audio(hook, b, up, down, ping_interval=0.05)
    assert wait_until(lambda: src.stats.pongs_received > 0 and dest.stats.pongs_received > 0)
    close_all(src, dest)
    a.close()
    d.close()
    proxy.close()
    assert sd.data == up and ss.data == down
    wire_dir = {"c2u": Direction.S2D, "u2c": Direction.D2S}  # source -> destination is client -> upstream
    nonces = set()
    for k, frames in seen.items():
        types = {t for _, _, t in frames}
        assert {MsgType.CONFIRM, MsgType.AUDIO}.issubset(types), types
        assert all(dirn is wire_dir[k] for dirn, _, _ in frames)
        seqs = [s for _, s, _ in frames]
        assert len(seqs) > 100 and seqs == sorted(set(seqs))           # unique and strictly increasing
        prefix = NONCE_PREFIX[wire_dir[k].name.lower()]
        nonces |= {make_nonce(prefix, s) for s in seqs}
    assert len(nonces) == len(seen["c2u"]) + len(seen["u2c"])           # no nonce reused anywhere
    assert any(t is MsgType.PING for _, _, t in seen["c2u"] + seen["u2c"])  # control traffic included


def test_sec14_cross_session_replay_rejected():
    """SEC-14 — A frame captured in one session cannot be replayed into a later session

    Expected: Replaying the old frame verbatim is rejected by the session-id check (session_rejects = 1);
    the same frame relabelled with the new session id fails AES-GCM authentication (auth_failures = 1);
    the new session's audio is byte-exact and no old audio is released"""
    captured = {}

    def capture(direction, index, frame):
        h = FrameHeader.unpack(frame[:HEADER_SIZE])
        if direction == "c2u" and h.msg_type is MsgType.AUDIO and "frame" not in captured:
            captured["frame"] = frame
        return [frame]

    b = generate_bundle()
    up1 = syn.white_noise(0.5, seed=14)
    dest, src, proxy, sd, _, a, d = run_secure_audio(capture, b, up1)
    sid1 = dest.session_id
    close_all(src, dest)
    a.close()
    d.close()
    proxy.close()
    assert sd.data == up1 and "frame" in captured

    audio_seen = {"n": 0}

    def replay(direction, index, frame):
        h = FrameHeader.unpack(frame[:HEADER_SIZE])
        if direction != "c2u" or h.msg_type is not MsgType.AUDIO:
            return [frame]
        audio_seen["n"] += 1
        if audio_seen["n"] != 3:
            return [frame]
        old = captured["frame"]
        oh = FrameHeader.unpack(old[:HEADER_SIZE])
        relabelled = dataclasses.replace(oh, session_id=h.session_id, seq=h.seq + 1000)
        return [frame, old, relabelled.pack() + old[HEADER_SIZE:]]

    up2 = syn.speech_like(1)
    dest, src, proxy, sd, _, a, d = run_secure_audio(replay, b, up2)
    s = dest.stats
    close_all(src, dest)
    a.close()
    d.close()
    proxy.close()
    assert dest.session_id != sid1
    assert s.session_rejects == 1 and s.auth_failures == 1 and s.seq_rejects == 0
    assert sd.data == up2                                                # nothing from session 1 released


def test_sec15_interruption_then_reconnect_with_fresh_session():
    """SEC-15 — Link interruption is detected, then a reconnection starts a fresh session context

    Expected: After the source connection is aborted mid-stream the destination link ends (CLOSED/FAILED)
    and holds only a prefix of the audio; all session-1 threads stop; the reconnection with the same bundle
    gets a new session id and fresh salts, streams byte-exact both ways with 0 auth failures"""
    b = generate_bundle()
    dest, src, _ = secure_pair()
    cd, cs = handshake(dest, src, b, b)
    sid1 = cd.session_id
    pcm = syn.speech_like(3)
    sink = MemorySink(FMT)
    a = VoiceLink(src, codec_for_role(b, Role.SOURCE), MemorySource(pcm, FMT, realtime=True), None).start()
    d = VoiceLink(dest, codec_for_role(b, Role.DESTINATION), None, sink).start()
    assert wait_until(lambda: len(sink.data) >= 10 * 640, timeout=5)
    src.conn.abort("simulated cable pull")
    assert wait_until(lambda: dest.conn.status.name in ("CLOSED", "FAILED"), timeout=8)
    for link in (a, d):
        link.close()
    close_all(src, dest)
    assert 0 < len(sink.data) < len(pcm) and pcm.startswith(sink.data)
    assert wait_until(lambda: alive_threads(f"sv-{src.conn.name}-") == [] == alive_threads(f"sv-{dest.conn.name}-"))

    dest2, src2, _ = secure_pair()
    cd2, cs2 = handshake(dest2, src2, b, b)
    assert not isinstance(cd2, Exception) and cd2.session_id == cs2.session_id
    assert cd2.session_id != sid1 and dest2.session_id != sid1
    up, down = syn.white_noise(1, seed=15), syn.sine_tone(440, 1)
    sd, ss = MemorySink(FMT), MemorySink(FMT)
    a2 = VoiceLink(src2, codec_for_role(b, Role.SOURCE), MemorySource(up, FMT), ss, send_policy="block").start()
    d2 = VoiceLink(dest2, codec_for_role(b, Role.DESTINATION), MemorySource(down, FMT), sd, send_policy="block").start()
    assert a2.wait_finished(20) and d2.wait_finished(20)
    close_all(src2, dest2)
    a2.close()
    d2.close()
    assert sd.data == up and ss.data == down
    assert dest2.stats.auth_failures == src2.stats.auth_failures == 0

"""VoiceLink: full-duplex audio over a MessageChannel through a PayloadCodec.

  send thread:    source.read_chunk -> codec.encode(header) -> channel AUDIO
  receive thread: channel AUDIO -> codec.decode(header) -> sink.write_chunk

When the source ends (or max_seconds is reached) an empty AUDIO message with
FLAG_END_OF_STREAM is sent so the peer knows this direction is complete.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from ..audio.base import AudioSink, AudioSource
from ..audio.streams import MicrophoneSource
from ..net.channel import MessageChannel
from ..net.errors import ChannelClosedError, NetError
from ..protocol.codec import PayloadCodec
from ..protocol.header import FLAG_END_OF_STREAM, MsgType

log = logging.getLogger("securevoice.app")


class InsecureModeError(PermissionError):
    pass


def _ip(addr) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(addr[0])


def enforce_insecure_policy(local_addr, peer_addr, source: Optional[AudioSource], allow_lab: bool) -> None:
    """Rules for any codec with insecure=True (the Phase 3 plaintext harness)."""
    if isinstance(source, MicrophoneSource):
        raise InsecureModeError("insecure plaintext mode refuses the live microphone; use synthetic/WAV fixtures")
    local, peer = _ip(local_addr), _ip(peer_addr)
    if local.is_loopback and peer.is_loopback:
        return
    if not allow_lab:
        raise InsecureModeError(
            f"insecure plaintext mode is localhost-only (link {local} <-> {peer}); "
            "use the explicit lab flag for a private LAN fixture test"
        )
    for ip in (local, peer):
        if not (ip.is_private or ip.is_link_local or ip.is_loopback):
            raise InsecureModeError(f"insecure lab mode allows only private/link-local addresses, got {ip}")


@dataclass
class VoiceStats:
    chunks_sent: int = 0
    pcm_bytes_sent: int = 0
    chunks_received: int = 0
    pcm_bytes_received: int = 0
    decode_errors: int = 0
    write_errors: int = 0
    eos_sent: bool = False
    eos_received: bool = False
    encode_ms_avg: float = 0.0     # classical encode time per frame (AES runs in the channel)
    decode_ms_avg: float = 0.0     # classical decode time per authenticated frame
    latency_ms_last: Optional[float] = None  # header send time -> receipt; meaningful only with synced clocks (localhost)
    errors: list = field(default_factory=list)


class VoiceLink:
    def __init__(self, channel: MessageChannel, codec: PayloadCodec, source: Optional[AudioSource] = None,
                 sink: Optional[AudioSink] = None, *, max_seconds: Optional[float] = None,
                 send_policy: str = "drop_oldest", allow_insecure_lab: bool = False) -> None:
        if getattr(codec, "insecure", True):
            if channel.secure:
                raise InsecureModeError("an insecure test codec cannot be used on a secure channel")
            enforce_insecure_policy(channel.conn.local_address, channel.conn.peer_address, source, allow_insecure_lab)
            log.warning("VoiceLink using INSECURE codec %r (test harness)", codec.name)
        elif not (channel.secure and channel.protected and channel.confirmed):
            # Normal operation: no plaintext and no classical-only mode.
            raise InsecureModeError("refusing classical-only/unauthenticated audio: complete the secure "
                                    "handshake (AES-GCM keys installed and CONFIRM verified) first")
        self.channel, self.codec, self.source, self.sink = channel, codec, source, sink
        self.max_seconds = max_seconds
        self.send_policy = send_policy
        self.stats = VoiceStats()
        self._stop = threading.Event()
        self._send_done = threading.Event()
        self._recv_done = threading.Event()
        self._peer_eos = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> "VoiceLink":
        if self.sink is not None:
            self.sink.start()
        if self.source is not None:
            self.source.start()
        else:  # receive-only: tell the peer immediately that nothing will come from us
            try:
                self._send_audio(b"", flags=FLAG_END_OF_STREAM, policy="block")
                self.stats.eos_sent = True
            except NetError as exc:
                self.stats.errors.append(f"send: {exc}")
            self._send_done.set()
        targets = [("recv", self._recv_loop)] + ([("send", self._send_loop)] if self.source is not None else [])
        for name, fn in targets:
            t = threading.Thread(target=fn, name=f"sv-voice-{name}", daemon=True)
            self._threads.append(t)
            t.start()
        return self

    def _send_audio(self, pcm: bytes, flags: int = 0, policy: Optional[str] = None) -> None:
        def build(h):
            t0 = time.perf_counter()
            body = self.codec.encode(h, pcm)
            if pcm:
                self.stats.encode_ms_avg += ((time.perf_counter() - t0) * 1000 - self.stats.encode_ms_avg) * 0.05
            return body
        self.channel.send_built(MsgType.AUDIO, self.codec.encoded_length(len(pcm)), build, flags=flags,
                                policy=policy or self.send_policy)

    def _send_loop(self) -> None:
        src = self.source
        assert src is not None
        frame = src.fmt.bytes_per_frame
        limit = None if self.max_seconds is None else int(self.max_seconds * src.fmt.bytes_per_second) // frame * frame
        sent = 0
        try:
            while not self._stop.is_set():
                if limit is not None and sent >= limit:
                    break
                chunk = src.read_chunk(0.25)
                if chunk is None:
                    if src.at_end:
                        break
                    continue
                if limit is not None and sent + len(chunk) > limit:
                    chunk = chunk[: limit - sent]
                self._send_audio(chunk)
                sent += len(chunk)
                self.stats.chunks_sent += 1
                self.stats.pcm_bytes_sent += len(chunk)
            if not self._stop.is_set():
                self._send_audio(b"", flags=FLAG_END_OF_STREAM, policy="block")
                self.stats.eos_sent = True
        except NetError as exc:
            self.stats.errors.append(f"send: {exc}")
        finally:
            self._send_done.set()

    def _recv_loop(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    msg = self.channel.receive(timeout=0.25)
                except ChannelClosedError:
                    return
                if msg is None or msg.header.msg_type is not MsgType.AUDIO:
                    continue
                try:
                    t0 = time.perf_counter()
                    pcm = self.codec.decode(msg.header, msg.body)
                    if pcm:
                        self.stats.decode_ms_avg += ((time.perf_counter() - t0) * 1000 - self.stats.decode_ms_avg) * 0.05
                        lat = (int(time.time() * 1000) - msg.header.send_time_ms) & 0xFFFFFFFF
                        self.stats.latency_ms_last = float(lat) if lat < 60_000 else None
                except Exception as exc:  # classical-layer validation failures (after AES verified)
                    self.stats.decode_errors += 1
                    log.warning("dropped undecodable audio frame seq=%d: %s", msg.header.seq, type(exc).__name__)
                    continue
                if msg.header.flags & FLAG_END_OF_STREAM:
                    self.stats.eos_received = True
                    self._peer_eos.set()
                    continue
                if self.sink is not None and pcm:
                    try:
                        self.sink.write_chunk(pcm)
                    except Exception as exc:
                        self.stats.write_errors += 1
                        self.stats.errors.append(f"sink: {exc}")
                        continue
                self.stats.chunks_received += 1
                self.stats.pcm_bytes_received += len(pcm)
        finally:
            self._recv_done.set()

    def wait_finished(self, timeout: Optional[float] = None) -> bool:
        """True once our direction is fully sent and the peer's end-of-stream arrived."""
        deadline = None if timeout is None else time.monotonic() + timeout
        if not self._send_done.wait(timeout):
            return False
        while not self._peer_eos.is_set() and not self._recv_done.is_set():
            if deadline is not None and time.monotonic() >= deadline:
                break
            self._peer_eos.wait(0.05)
        return self._peer_eos.is_set()

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=3.0)

    def close(self, send_eos: bool = False) -> None:
        """Stop both directions and release the audio endpoints. With send_eos=True the
        peer is told that our outgoing stream ended (used by the GUI 'Stop audio')."""
        self.stop()
        if send_eos and not self.stats.eos_sent and self.channel.is_open:
            try:
                self._send_audio(b"", flags=FLAG_END_OF_STREAM, policy="block")
                self.stats.eos_sent = True
            except (NetError, ValueError):
                pass
        for endpoint in (self.source, self.sink):
            if endpoint is not None:
                try:
                    endpoint.close()
                except Exception as exc:
                    self.stats.errors.append(f"close: {exc}")

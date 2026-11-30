"""TEST/EXPERIMENT HARNESS: run two real encrypted endpoints through the keyless LabRelay on 127.0.0.1
in one process. Used by the integration tests (tests/labutil.py) and the Phase 8 detection-rate
experiment. Normal application code never imports this package (guarded by test NT-11c)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from ..app.secure_session import SecureHandshake, codec_for_role
from ..app.voice_link import VoiceLink
from ..audio import AudioFormat, MemorySink, MemorySource
from ..crypto.keys import KeyBundle, generate_bundle
from ..lab.attacks import AttackSpec
from ..lab.relay import LabRelay, RelayConfig
from ..net import HandshakeError, Listener, MessageChannel, Role, connect

FMT = AudioFormat()
CHUNK = FMT.bytes_per_chunk


@dataclass
class RelayRun:
    dest_error: Optional[str] = None
    src_error: Optional[str] = None
    dest_data: bytes = b""
    src_data: bytes = b""
    dest_stats: object = None
    src_stats: object = None
    dest_conn: dict = field(default_factory=dict)
    src_conn: dict = field(default_factory=dict)
    dest_finished: bool = False
    src_finished: bool = False
    elapsed: float = 0.0
    relay: dict = field(default_factory=dict)


def chunks_without(pcm: bytes, missing: set[int]) -> bytes:
    """pcm with the given 1-based 640-byte chunks removed."""
    return b"".join(pcm[i:i + CHUNK] for n, i in enumerate(range(0, len(pcm), CHUNK), start=1) if n not in missing)


def run_through_relay(spec: Optional[AttackSpec], up: bytes, down: bytes, timeout: float = 15.0,
                      capture_dir=None, bundle: Optional[KeyBundle] = None) -> RelayRun:
    bundle = bundle or generate_bundle()
    dest_lst = Listener("127.0.0.1", 0)
    relay = LabRelay(RelayConfig("127.0.0.1", 0, "127.0.0.1", dest_lst.port, capture_dir=capture_dir))
    if spec is not None:
        relay.set_policy(spec)
    relay.start()
    run = RelayRun()
    box: dict = {}

    def dest_side():
        conn = dest_lst.accept(timeout=10, idle_timeout=None)
        if conn is None:
            run.dest_error = "no connection"
            return
        ch = MessageChannel(conn, Role.DESTINATION, secure=True, ping_interval=None).start()
        box["dest_ch"] = ch
        try:
            SecureHandshake(bundle, 16000, 1, 20, timeout=5).perform(ch)
        except HandshakeError as exc:
            run.dest_error = str(exc)
            return
        sink = MemorySink(FMT)
        link = VoiceLink(ch, codec_for_role(bundle, Role.DESTINATION), MemorySource(down, FMT), sink,
                         send_policy="block").start()
        box["dest_link"], box["dest_sink"] = link, sink
        run.dest_finished = link.wait_finished(timeout)

    t0 = time.monotonic()
    t = threading.Thread(target=dest_side)
    t.start()
    src_conn = connect("127.0.0.1", relay.listen_port, timeout=5, idle_timeout=None)
    src = MessageChannel(src_conn, Role.SOURCE, secure=True, ping_interval=None).start()
    src_link = src_sink = None
    try:
        SecureHandshake(bundle, 16000, 1, 20, timeout=5).perform(src)
        src_sink = MemorySink(FMT)
        src_link = VoiceLink(src, codec_for_role(bundle, Role.SOURCE), MemorySource(up, FMT), src_sink,
                             send_policy="block").start()
        run.src_finished = src_link.wait_finished(timeout)
    except HandshakeError as exc:
        run.src_error = str(exc)
    t.join(timeout + 10)
    run.elapsed = time.monotonic() - t0
    dest = box.get("dest_ch")
    run.dest_stats, run.src_stats = (dest.stats if dest else None), src.stats
    if dest:
        run.dest_conn = {"status": dest.conn.status.value, "reason": dest.conn.close_reason}
    run.src_conn = {"status": src.conn.status.value, "reason": src.conn.close_reason}
    run.relay = relay.snapshot()
    for ch in (src, dest):
        if ch is not None:
            ch.close()
    for link in (src_link, box.get("dest_link")):
        if link is not None:
            link.close()
    run.dest_data = box["dest_sink"].data if "dest_sink" in box else b""
    run.src_data = src_sink.data if src_sink else b""
    relay.stop()
    dest_lst.close()
    return run

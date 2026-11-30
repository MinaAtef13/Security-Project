"""Passive observation of relayed frames: only what a keyless relay can see.

Records per frame: relay timestamps, direction, message type, seq, session id,
sizes, a 16-byte ciphertext preview and the relay's own action. Aggregates:
frame/byte counters, frames per second, bitrate, frame-size histogram,
inter-arrival jitter, ciphertext byte histogram -> Shannon entropy and
chi-square vs uniform, plus the public (clear) handshake fields.
Entropy near 8 bits/byte does NOT by itself prove security.
"""

from __future__ import annotations

import json
import math
import threading
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

import numpy as np

from ..protocol.header import HEADER_SIZE, FrameHeader, HeaderError, MsgType

CLEAR_TYPES = (MsgType.HELLO, MsgType.HELLO_ACK)
DIRECTIONS = ("S2D", "D2S")


@dataclass
class FrameRecord:
    t_wall: float
    t_rel: float
    direction: str
    msg_type: str
    seq: Optional[int]
    session_id: str
    payload_len: int
    wire_len: int
    preview: str
    action: str


class Observer:
    def __init__(self, max_records: int = 2000, capture_dir: Optional[str] = None) -> None:
        self._lock = threading.Lock()
        self._records: deque[FrameRecord] = deque(maxlen=max_records)
        self._t0 = time.monotonic()
        self.frames = {d: 0 for d in DIRECTIONS}
        self.bytes = {d: 0 for d in DIRECTIONS}
        self.by_type: Counter = Counter()
        self.size_hist: Counter = Counter()
        self.byte_hist = np.zeros(256, dtype=np.int64)
        self.cipher_bytes = 0
        self._last_arrival = {d: None for d in DIRECTIONS}
        self._gaps = {d: deque(maxlen=500) for d in DIRECTIONS}
        self._recent = deque()  # (t, direction, wire_len) for rate over last second
        self.public_handshake: dict = {}
        self._capture = None
        if capture_dir:
            Path(capture_dir).mkdir(parents=True, exist_ok=True)
            self._capture = open(Path(capture_dir) / "relay_frames.jsonl", "a", encoding="utf-8")

    def record(self, direction: str, frame: bytes, action: str = "forwarded") -> FrameRecord:
        now = time.monotonic()
        try:
            h: Optional[FrameHeader] = FrameHeader.unpack(frame[:HEADER_SIZE])
        except HeaderError:
            h = None
        body = frame[HEADER_SIZE:]
        rec = FrameRecord(
            t_wall=time.time(), t_rel=now - self._t0, direction=direction,
            msg_type=h.msg_type.name if h else "UNPARSED", seq=h.seq if h else None,
            session_id=h.session_id.hex() if h else "", payload_len=len(body), wire_len=len(frame) + 4,
            preview=body[:16].hex(), action=action,
        )
        with self._lock:
            self._records.append(rec)
            if action != "observed-only":
                self.frames[direction] += 1
                self.bytes[direction] += rec.wire_len
            self.by_type[rec.msg_type] += 1
            self.size_hist[rec.wire_len] += 1
            last = self._last_arrival[direction]
            if last is not None:
                self._gaps[direction].append(now - last)
            self._last_arrival[direction] = now
            self._recent.append((now, direction, rec.wire_len))
            while self._recent and now - self._recent[0][0] > 1.0:
                self._recent.popleft()
            if h is not None and h.msg_type in CLEAR_TYPES:
                self._note_public(h, body)
            elif h is not None and body:
                self.byte_hist += np.bincount(np.frombuffer(body, dtype=np.uint8), minlength=256)
                self.cipher_bytes += len(body)
        if self._capture:
            self._capture.write(json.dumps(asdict(rec)) + "\n")
        return rec

    def _note_public(self, h: FrameHeader, body: bytes) -> None:
        try:
            doc = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return
        if isinstance(doc, dict):
            keep = {k: doc.get(k) for k in ("proto", "suite", "codec", "build", "rate", "channels", "chunk_ms", "salt")}
            self.public_handshake[h.msg_type.name] = keep

    def entropy_bits_per_byte(self) -> Optional[float]:
        n = self.cipher_bytes
        if n == 0:
            return None
        p = self.byte_hist[self.byte_hist > 0] / n
        return float(-(p * np.log2(p)).sum())

    def chi_square_uniform(self) -> Optional[float]:
        """Pearson chi-square vs uniform over 256 byte values (255 dof; mean 255 if uniform)."""
        n = self.cipher_bytes
        if n == 0:
            return None
        e = n / 256
        return float(((self.byte_hist - e) ** 2 / e).sum())

    def records(self, last: int = 200) -> list[FrameRecord]:
        with self._lock:
            return list(self._records)[-last:]

    def snapshot(self) -> dict:
        with self._lock:
            now = time.monotonic()
            fps = {d: sum(1 for t, dd, _ in self._recent if dd == d and now - t <= 1.0) for d in DIRECTIONS}
            bps = {d: sum(w for t, dd, w in self._recent if dd == d and now - t <= 1.0) * 8 for d in DIRECTIONS}
            jitter = {}
            for d in DIRECTIONS:
                g = list(self._gaps[d])
                if len(g) > 1:
                    mean = sum(g) / len(g)
                    jitter[d] = {"mean_ms": mean * 1000, "std_ms": math.sqrt(sum((x - mean) ** 2 for x in g) / len(g)) * 1000}
            common_size = self.size_hist.most_common(1)[0][0] if self.size_hist else None
            return {
                "frames": dict(self.frames), "bytes": dict(self.bytes), "by_type": dict(self.by_type),
                "fps": fps, "bitrate_bps": bps, "jitter": jitter, "most_common_wire_size": common_size,
                "cipher_bytes": self.cipher_bytes, "entropy_bits_per_byte": self.entropy_bits_per_byte(),
                "chi_square_uniform": self.chi_square_uniform(), "public_handshake": dict(self.public_handshake),
            }

    def close(self) -> None:
        if self._capture:
            self._capture.close()
            self._capture = None

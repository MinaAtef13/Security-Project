"""Lab fault scenarios applied by the relay (integrity / fault-injection, NOT cryptanalysis).

Targets are chosen by AUDIO-frame index in one direction (1-based), so runs are
reproducible; any randomness uses the scenario seed. Each policy returns a list
of actions for the relay: ("send", frame) / ("raw", bytes) / ("sleep", s) / ("close", reason).
Encryption does not prevent denial of service: drop/delay/kill/flood disrupt the call;
the endpoints can only detect and report it.
"""

from __future__ import annotations

import json
import os
import random
from dataclasses import dataclass
from typing import Callable, Optional

from ..protocol.header import FLAG_END_OF_STREAM, HEADER_SIZE, FrameHeader, HeaderError, MsgType

SCENARIOS: dict[str, str] = {
    "AC-0": "Passthrough (control): forward everything unchanged",
    "AC-1": "Flip one ciphertext bit in the selected audio frames",
    "AC-2": "Alter an authenticated header field (send time) in the selected frames",
    "AC-3": "Replay: forward each selected frame twice",
    "AC-4": "Drop the selected audio frames",
    "AC-5": "Delay the selected frames by delay_ms before forwarding",
    "AC-6": "Inject a forged huge-seq frame and a forged plaintext BYE",
    "AC-7": "Tamper with the HELLO salt (handshake)",
    "AC-8": "Corrupt the length prefix at the selected frame (stream desync)",
    "AC-8K": "Kill both links at the selected frame",
    "AC-9": "Flood: inject 60 forged frames at the selected frame",
    "AC-10": "Reorder: swap the selected frame with the next one",
}


@dataclass(frozen=True)
class AttackSpec:
    scenario: str = "AC-0"
    direction: str = "S2D"
    start_index: int = 50
    count: int = 1
    delay_ms: int = 300
    seed: int = 401

    def __post_init__(self) -> None:
        if self.scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {self.scenario}")
        if self.direction not in ("S2D", "D2S"):
            raise ValueError("direction must be S2D or D2S")
        if self.start_index < 1 or self.count < 1 or not 0 <= self.delay_ms <= 60_000:
            raise ValueError("start_index >= 1, count >= 1, delay_ms 0..60000")

    def describe(self) -> str:
        return f"{self.scenario} {SCENARIOS[self.scenario]} [{self.direction}, audio frame #{self.start_index}, count {self.count}" + \
            (f", delay {self.delay_ms} ms" if self.scenario == "AC-5" else "") + f", seed {self.seed}]"


Action = tuple


class AttackPolicy:
    def __init__(self, spec: AttackSpec, on_event: Optional[Callable[[str, str], None]] = None) -> None:
        self.spec = spec
        self._rng = random.Random(spec.seed)
        self._audio_index = {"S2D": 0, "D2S": 0}
        self._held: Optional[bytes] = None
        self._on_event = on_event or (lambda kind, detail: None)
        self.actions_taken = 0

    def _event(self, detail: str) -> None:
        self.actions_taken += 1
        self._on_event(self.spec.scenario, detail)

    def _selected(self, idx: int) -> bool:
        return self.spec.start_index <= idx < self.spec.start_index + self.spec.count

    def on_frame(self, direction: str, frame: bytes) -> list[Action]:
        s = self.spec
        try:
            h = FrameHeader.unpack(frame[:HEADER_SIZE])
        except HeaderError:
            return [("send", frame)]
        if s.scenario == "AC-7" and direction == "S2D" and h.msg_type is MsgType.HELLO:
            return [("send", self._tamper_hello(h, frame))]
        if direction != s.direction or h.msg_type is not MsgType.AUDIO or h.flags & FLAG_END_OF_STREAM:
            if self._held is not None and direction == s.direction:  # reorder partner arrived (non-audio)
                held, self._held = self._held, None
                return [("send", frame), ("send", held)]
            return [("send", frame)]
        self._audio_index[direction] += 1
        idx = self._audio_index[direction]
        if self._held is not None:  # AC-10: forward the next frame first, then the held one
            held, self._held = self._held, None
            self._event(f"reorder: sent seq={h.seq} before held frame")
            return [("send", frame), ("send", held)]
        if not self._selected(idx) or s.scenario == "AC-0":
            return [("send", frame)]
        body_off = HEADER_SIZE
        if s.scenario == "AC-1":
            f = bytearray(frame)
            pos = body_off + self._rng.randrange(max(1, len(frame) - body_off))
            f[pos] ^= 1 << self._rng.randrange(8)
            self._event(f"flipped 1 bit at body offset {pos - body_off} seq={h.seq}")
            return [("send", bytes(f))]
        if s.scenario == "AC-2":
            f = bytearray(frame)
            f[24] ^= 0xFF  # send_time_ms (authenticated header field)
            self._event(f"altered header send_time seq={h.seq}")
            return [("send", bytes(f))]
        if s.scenario == "AC-3":
            self._event(f"replayed seq={h.seq} (sent twice)")
            return [("send", frame), ("send", frame)]
        if s.scenario == "AC-4":
            self._event(f"dropped seq={h.seq}")
            return []
        if s.scenario == "AC-5":
            self._event(f"delayed seq={h.seq} by {s.delay_ms} ms")
            return [("sleep", s.delay_ms / 1000), ("send", frame)]
        if s.scenario == "AC-6":
            forged = FrameHeader(MsgType.AUDIO, h.direction, h.session_id, 2**40 + idx, 0, h.payload_len).pack() + os.urandom(h.payload_len)
            bye = FrameHeader(MsgType.BYE, h.direction, h.session_id, 2**41 + idx, 0, 5).pack() + b"fake!"
            self._event(f"injected forged frame seq={2**40 + idx} and forged BYE before seq={h.seq}")
            return [("send", forged), ("send", frame), ("send", bye)]
        if s.scenario == "AC-8":
            self._event(f"sent corrupt length prefix 0xFFFFFFFF instead of seq={h.seq}")
            return [("raw", b"\xff\xff\xff\xff" + os.urandom(16))]
        if s.scenario == "AC-8K":
            self._event(f"killed both links at seq={h.seq}")
            return [("close", "lab scenario AC-8K: relay killed the links")]
        if s.scenario == "AC-9":
            out = []
            for k in range(60):
                fh = FrameHeader(MsgType.AUDIO, h.direction, h.session_id, 2**40 + k, 0, h.payload_len)
                out.append(("send", fh.pack() + os.urandom(h.payload_len)))
            self._event(f"flooded 60 forged frames before seq={h.seq}")
            return out + [("send", frame)]
        if s.scenario == "AC-10":
            self._held = frame
            self._event(f"holding seq={h.seq} to reorder")
            return []
        return [("send", frame)]

    def _tamper_hello(self, h: FrameHeader, frame: bytes) -> bytes:
        try:
            doc = json.loads(frame[HEADER_SIZE:].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return frame
        doc["salt"] = self._rng.randbytes(16).hex()
        body = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
        self._event("replaced the HELLO salt")
        return FrameHeader(h.msg_type, h.direction, h.session_id, h.seq, h.send_time_ms, len(body)).pack() + body

"""32-byte message header (sent in clear; becomes the AES-GCM AAD in Phase 4).

    magic "SV"(2) ver(1) type(1) direction(1) flags(1) reserved(2)
    session_id(8) seq u64(8) send_time_ms u32(4) payload_len u32(4)     big-endian
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

MAGIC = b"SV"
VERSION = 1
HEADER_SIZE = 32
MAX_BODY = 8192
MIN_FRAME = HEADER_SIZE
MAX_FRAME = HEADER_SIZE + MAX_BODY
FLAG_END_OF_STREAM = 0x01
_KNOWN_FLAGS = FLAG_END_OF_STREAM
_STRUCT = struct.Struct(">2sBBBBH8sQII")
assert _STRUCT.size == HEADER_SIZE


class HeaderError(ValueError):
    pass


class MsgType(IntEnum):
    HELLO = 1
    HELLO_ACK = 2
    CONFIRM = 3
    AUDIO = 4
    PING = 5
    PONG = 6
    BYE = 7


class Direction(IntEnum):
    S2D = 1  # sent by the Source endpoint
    D2S = 2  # sent by the Destination endpoint


@dataclass(frozen=True)
class FrameHeader:
    msg_type: MsgType
    direction: Direction
    session_id: bytes
    seq: int
    send_time_ms: int
    payload_len: int
    flags: int = 0
    version: int = VERSION

    def __post_init__(self) -> None:
        if len(self.session_id) != 8:
            raise HeaderError("session_id must be 8 bytes")
        if not 0 <= self.seq < 2**64:
            raise HeaderError("seq out of range")
        if not 0 <= self.payload_len <= MAX_BODY:
            raise HeaderError(f"payload_len must be 0..{MAX_BODY}")
        if not 0 <= self.send_time_ms < 2**32:
            raise HeaderError("send_time_ms out of range")
        if self.flags & ~_KNOWN_FLAGS:
            raise HeaderError("unknown flag bits")

    def pack(self) -> bytes:
        return _STRUCT.pack(MAGIC, self.version, int(self.msg_type), int(self.direction), self.flags, 0,
                            bytes(self.session_id), self.seq, self.send_time_ms, self.payload_len)

    @classmethod
    def unpack(cls, data: bytes) -> "FrameHeader":
        if len(data) < HEADER_SIZE:
            raise HeaderError("frame shorter than header")
        magic, ver, mtype, direction, flags, reserved, sid, seq, t_ms, plen = _STRUCT.unpack_from(data)
        if magic != MAGIC:
            raise HeaderError("bad magic")
        if ver != VERSION:
            raise HeaderError(f"unsupported version {ver}")
        if reserved != 0:
            raise HeaderError("reserved bits set")
        try:
            mt, dr = MsgType(mtype), Direction(direction)
        except ValueError as exc:
            raise HeaderError(str(exc)) from exc
        return cls(mt, dr, sid, seq, t_ms, plen, flags, ver)

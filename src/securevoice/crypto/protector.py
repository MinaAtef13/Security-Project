"""GcmProtector: AES-256-GCM sealing of every post-handshake frame body.

    nonce = direction prefix (4 B) || header.seq (8 B)          96 bits, unique per key
    AAD   = packed 32-byte header || session context (32 B)
            header: version, type, direction, flags, session_id, seq, send_time_ms, payload_len
            context: transcript hash (binds suite, audio format, salts, session id)
Sending and receiving use different per-direction keys.
"""

from __future__ import annotations

from ..protocol.header import FrameHeader
from .aead import TAG_SIZE, AesGcm, make_nonce
from .keys import NONCE_PREFIX, SessionKeys

MAX_FRAMES_PER_SESSION = 2**32  # conservative re-key limit; far above any lab session


class SessionLimitReached(Exception):
    pass


class GcmProtector:
    overhead = TAG_SIZE

    def __init__(self, send_key: bytes, send_dir: str, recv_key: bytes, recv_dir: str, context: bytes) -> None:
        if send_dir == recv_dir:
            raise ValueError("send and receive directions must differ")
        if len(context) != 32:
            raise ValueError("context must be 32 bytes")
        self._send = AesGcm(send_key)
        self._recv = AesGcm(recv_key)
        self._send_prefix = NONCE_PREFIX[send_dir]
        self._recv_prefix = NONCE_PREFIX[recv_dir]
        self._context = bytes(context)

    @classmethod
    def for_role(cls, keys: SessionKeys, is_source: bool, context: bytes) -> "GcmProtector":
        if is_source:
            return cls(keys.k_s2d, "s2d", keys.k_d2s, "d2s", context)
        return cls(keys.k_d2s, "d2s", keys.k_s2d, "s2d", context)

    def _aad(self, header: FrameHeader) -> bytes:
        return header.pack() + self._context

    def seal(self, header: FrameHeader, plaintext: bytes) -> bytes:
        if header.seq >= MAX_FRAMES_PER_SESSION:
            raise SessionLimitReached("frame limit for this session reached; start a new session")
        return self._send.encrypt(make_nonce(self._send_prefix, header.seq), plaintext, self._aad(header))

    def open(self, header: FrameHeader, body: bytes) -> bytes:
        if len(body) < TAG_SIZE:
            raise ValueError("body shorter than the GCM tag")
        return self._recv.decrypt(make_nonce(self._recv_prefix, header.seq), body, self._aad(header))

    def __repr__(self) -> str:
        return "GcmProtector(<redacted>)"

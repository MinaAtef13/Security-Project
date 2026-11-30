"""Length-prefixed framing over a byte stream (TCP has no message boundaries).

    | u32 big-endian length | frame bytes (length) |

FrameDecoder is incremental: feed() any number of bytes (a partial frame, one
frame, or many coalesced frames) and it returns every completed frame. The
length is validated as soon as the 4-byte prefix arrives, so an oversized
length is rejected before any memory is reserved for it.
"""

from __future__ import annotations

import struct

from .header import MAX_FRAME, MIN_FRAME

_LEN = struct.Struct(">I")
PREFIX_SIZE = _LEN.size


class FramingError(ValueError):
    pass


class FrameTooLarge(FramingError):
    pass


class TruncatedFrame(FramingError):
    pass


def encode_frame(frame: bytes, max_frame: int = MAX_FRAME, min_frame: int = MIN_FRAME) -> bytes:
    n = len(frame)
    if n > max_frame:
        raise FrameTooLarge(f"frame of {n} bytes exceeds limit {max_frame}")
    if n < min_frame:
        raise FramingError(f"frame of {n} bytes is below minimum {min_frame}")
    return _LEN.pack(n) + bytes(frame)


class FrameDecoder:
    def __init__(self, max_frame: int = MAX_FRAME, min_frame: int = MIN_FRAME) -> None:
        if not 1 <= min_frame <= max_frame:
            raise ValueError("need 1 <= min_frame <= max_frame")
        self.max_frame = max_frame
        self.min_frame = min_frame
        self._buf = bytearray()
        self.error: FramingError | None = None  # set once the stream is unrecoverable

    def feed(self, data: bytes) -> list[bytes]:
        """Return all frames completed so far. If a bad length prefix follows complete
        frames in the same buffer, those frames are still returned and `error` is set;
        the error is raised if no complete frame precedes it, and on any later call."""
        if self.error is not None:
            raise self.error
        self._buf += data
        frames: list[bytes] = []
        pos = 0
        buf = self._buf
        while len(buf) - pos >= PREFIX_SIZE:
            (n,) = _LEN.unpack_from(buf, pos)
            if n > self.max_frame or n < self.min_frame:
                self.error = (FrameTooLarge(f"length prefix {n} exceeds limit {self.max_frame}") if n > self.max_frame
                              else FramingError(f"length prefix {n} is below minimum {self.min_frame}"))
                del buf[:]
                if not frames:
                    raise self.error
                return frames
            end = pos + PREFIX_SIZE + n
            if end > len(buf):
                break  # partial frame: wait for more bytes
            frames.append(bytes(buf[pos + PREFIX_SIZE:end]))
            pos = end
        if pos:
            del buf[:pos]
        return frames

    def eof(self) -> None:
        """Call at end of stream; raises if a frame was cut off."""
        if self._buf:
            raise TruncatedFrame(f"stream ended with {len(self._buf)} byte(s) of an incomplete frame")

    @property
    def pending(self) -> int:
        return len(self._buf)

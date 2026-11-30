"""Wire protocol: 32-byte header and length-prefixed framing (pure, no I/O, no crypto)."""

from .codec import FrameProtector, PayloadCodec
from .framing import FrameDecoder, FrameTooLarge, FramingError, TruncatedFrame, encode_frame
from .header import (
    FLAG_END_OF_STREAM,
    HEADER_SIZE,
    MAX_BODY,
    MAX_FRAME,
    MIN_FRAME,
    Direction,
    FrameHeader,
    HeaderError,
    MsgType,
)

__all__ = [
    "FrameHeader", "HeaderError", "MsgType", "Direction", "HEADER_SIZE", "MAX_BODY", "MAX_FRAME",
    "MIN_FRAME", "FLAG_END_OF_STREAM", "FrameDecoder", "FramingError", "FrameTooLarge",
    "TruncatedFrame", "encode_frame", "PayloadCodec", "FrameProtector",
]

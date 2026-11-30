"""NT-01/NT-02: header and length-prefixed framing (pure functions)."""

import struct

import pytest

from securevoice.protocol import (
    FLAG_END_OF_STREAM,
    MAX_FRAME,
    Direction,
    FrameDecoder,
    FrameHeader,
    FrameTooLarge,
    FramingError,
    HeaderError,
    MsgType,
    TruncatedFrame,
    encode_frame,
)


def hdr(**kw):
    base = dict(msg_type=MsgType.AUDIO, direction=Direction.S2D, session_id=b"12345678", seq=7,
                send_time_ms=123, payload_len=640, flags=FLAG_END_OF_STREAM)
    base.update(kw)
    return FrameHeader(**base)


def test_nt01_header_round_trip_and_layout():
    """NT-01a — 32-byte frame header layout and round trip

    Expected: 32 bytes starting 'SV', version 1; unpack(pack(h)) == h; fields at the documented offsets"""
    h = hdr()
    packed = h.pack()
    assert len(packed) == 32 and packed[:2] == b"SV" and packed[2] == 1
    assert FrameHeader.unpack(packed) == h
    assert packed[24:28] == struct.pack(">I", 123) and packed[28:32] == struct.pack(">I", 640)


@pytest.mark.parametrize("mutate,msg", [
    (lambda b: b"XX" + b[2:], "magic"),
    (lambda b: b[:2] + b"\x09" + b[3:], "version"),
    (lambda b: b[:3] + b"\x63" + b[4:], "MsgType"),
    (lambda b: b[:4] + b"\x07" + b[5:], "Direction"),
    (lambda b: b[:6] + b"\x00\x01" + b[8:], "reserved"),
    (lambda b: b[:31], "shorter"),
])
def test_nt01_bad_headers_rejected(mutate, msg):
    """NT-01b — Malformed headers are rejected

    Expected: HeaderError naming magic/version/type/direction/reserved/length"""
    with pytest.raises(HeaderError, match=msg):
        FrameHeader.unpack(mutate(hdr().pack()))


def test_nt01_field_limits():
    """NT-01c — Header field range limits

    Expected: HeaderError for each out-of-range field"""
    for bad in (dict(session_id=b"short"), dict(payload_len=8193), dict(seq=-1), dict(flags=0x80)):
        with pytest.raises(HeaderError):
            hdr(**bad)


def test_nt02_encode_decode_single_and_limits():
    """NT-02a — Frame encode/decode and size limits

    Expected: Length prefix 40; decoder returns the frame; oversize raises FrameTooLarge; short frame raises FramingError"""
    frame = bytes(range(40))
    data = encode_frame(frame)
    assert data[:4] == struct.pack(">I", 40)
    assert FrameDecoder().feed(data) == [frame]
    with pytest.raises(FrameTooLarge):
        encode_frame(bytes(MAX_FRAME + 1))
    with pytest.raises(FramingError):
        encode_frame(bytes(5))  # below 32-byte header minimum


def test_nt02_partial_input_byte_by_byte():
    """NT-02b — Decoder handles input fed one byte at a time

    Expected: All frames recovered; nothing pending"""
    frames = [bytes([i]) * (32 + i) for i in range(5)]
    stream = b"".join(encode_frame(f) for f in frames)
    dec, out = FrameDecoder(), []
    for b in stream:
        out += dec.feed(bytes([b]))
    assert out == frames and dec.pending == 0


def test_nt02_coalesced_frames_in_one_buffer():
    """NT-02c — Decoder handles 100 coalesced frames in one buffer

    Expected: 99 frames returned; the partial last frame completes on the next feed"""
    frames = [i.to_bytes(4, "big") * 10 for i in range(100)]
    stream = b"".join(encode_frame(f) for f in frames)
    dec = FrameDecoder()
    first = dec.feed(stream[:-3])  # last frame incomplete
    assert first == frames[:99] and dec.pending == len(encode_frame(frames[99])) - 3
    assert dec.feed(stream[-3:]) == frames[99:]


def test_nt02_intact_frames_before_corrupt_prefix_are_kept():
    """NT-02d — Intact frames before a corrupt length prefix are kept

    Expected: Good frames returned with decoder.error set; next feed raises FrameTooLarge

    Regression (found in Phase 6): frames completed in the same buffer as a corrupt
    length prefix used to be discarded."""
    good = [bytes([i]) * 40 for i in range(3)]
    dec = FrameDecoder()
    out = dec.feed(b"".join(encode_frame(f) for f in good) + b"\xff\xff\xff\xff" + bytes(10))
    assert out == good and isinstance(dec.error, FrameTooLarge)
    with pytest.raises(FrameTooLarge):
        dec.feed(b"more")


def test_nt02_oversized_zero_and_truncated():
    """NT-02e — Oversized, zero-length and truncated frames

    Expected: FrameTooLarge, FramingError and TruncatedFrame respectively"""
    with pytest.raises(FrameTooLarge):
        FrameDecoder().feed(struct.pack(">I", 1 << 20))  # rejected from the prefix alone
    with pytest.raises(FramingError):
        FrameDecoder().feed(struct.pack(">I", 0))
    dec = FrameDecoder()
    dec.feed(encode_frame(bytes(40))[:10])
    with pytest.raises(TruncatedFrame):
        dec.eof()
    FrameDecoder().eof()  # clean end is fine

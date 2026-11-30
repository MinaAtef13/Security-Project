"""CR-06..CR-09: full classical chain, GCM protector (tamper/truncation, session limit), bounds,
overhead and independence."""

import ast
import os
import random
from pathlib import Path

import pytest

import securevoice.crypto as crypto_pkg
from securevoice.audio import synthetic as syn
from securevoice.crypto.aead import TAG_SIZE, InvalidTag
from securevoice.crypto.classical_codec import MAX_PCM_PER_FRAME, ClassicalAudioCodec, ClassicalLayers
from securevoice.crypto.codec25 import EncodingError
from securevoice.crypto.keys import ClassicalParams, derive_session_keys, generate_bundle, new_session_salt
from securevoice.crypto.playfair5 import PlayfairError
from securevoice.crypto.protector import MAX_FRAMES_PER_SESSION, GcmProtector, SessionLimitReached
from securevoice.protocol.header import MAX_BODY, Direction, FrameHeader, MsgType

WORKED = ClassicalParams(7, 3, "SECUREVOICE")


def hdr(seq=0, n=0, direction=Direction.S2D, **kw):
    return FrameHeader(kw.pop("msg_type", MsgType.AUDIO), direction, kw.pop("sid", b"SESSION1"), seq, 0, n, **kw)


def test_cr06_worked_full_chain_vector():
    """CR-06a — Combined classical chain worked vector (encode -> Affine -> Playfair)

    Expected: 0x5C -> BFDE -> LOZG -> MVXK; decryption returns 0x5C"""
    layers = ClassicalLayers(WORKED)
    assert layers.encrypt(b"\x5c") == "MVXK"   # BFDE -> LOZG -> MVXK
    assert layers.decrypt("MVXK") == b"\x5c"


def test_cr06_exhaustive_bytes_and_random_pcm_with_random_keys():
    """CR-06b — Classical chain round trip for all 256 bytes and seeded random PCM with random keys

    Expected: Decrypt(encrypt(x)) == x for every byte value and every random PCM buffer"""
    rng = random.Random(4)
    for _ in range(10):
        b = generate_bundle()
        layers = ClassicalLayers(b.s2d)
        assert layers.decrypt(layers.encrypt(bytes(range(256)))) == bytes(range(256))
        pcm = rng.randbytes(rng.randint(0, 2044))  # seeded data; keys stay CSPRNG (property must hold for any key)
        assert layers.decrypt(layers.encrypt(pcm)) == pcm


@pytest.mark.parametrize("pcm", [bytes(640), b"\xff" * 640, b"\x55" * 640, b"\xaa" * 640,
                                 b"\x00\xff" * 320, syn.sine_tone(440, 0.02), syn.silence(0.02)],
                         ids=["zeros", "ff", "55", "aa", "alt", "tone", "silence"])
def test_cr06_repeated_patterns(pcm):
    """CR-06c — Classical chain on repeated/structured PCM patterns

    Expected: Output is 4x input length; aligned pairs distinct; round trip exact"""
    layers = ClassicalLayers(WORKED)
    text = layers.encrypt(pcm)
    assert len(text) == 4 * len(pcm)
    assert all(text[i] != text[i + 1] for i in range(0, len(text), 2))
    assert layers.decrypt(text) == pcm


def test_cr06_malformed_classical_bodies():
    """CR-06d — Malformed classical bodies are rejected

    Expected: EncodingError('invalid pair') or the specific error for each malformed body"""
    codec = ClassicalAudioCodec(WORKED, WORKED)
    h = hdr()
    for body, exc in [(b"\xff\xfe", ValueError), (b"MVX", PlayfairError), (b"MVXJ", PlayfairError),
                      (b"mvxk", PlayfairError), (b"MMXK", PlayfairError)]:
        with pytest.raises(exc):
            codec.decode(h, body)
    # valid Playfair/Affine input whose inverse is not a valid L0 encoding -> pair-position check
    layers = ClassicalLayers(WORKED)
    forged = layers.playfair.encrypt_pairs(layers.affine.encrypt("EAEA"))
    with pytest.raises(EncodingError, match="invalid pair"):
        codec.decode(h, forged.encode())


def test_cr06_bounds_and_overhead():
    """CR-06e — Frame size bounds and 4x expansion

    Expected: MAX_PCM_PER_FRAME = 2044; 640 B PCM -> 2560 letters; oversize PCM raises ValueError"""
    codec = ClassicalAudioCodec(WORKED, WORKED)
    assert MAX_PCM_PER_FRAME == (MAX_BODY - TAG_SIZE) // 4 == 2044
    assert codec.encoded_length(640) == 2560 and codec.encoded_length(2044) + TAG_SIZE <= MAX_BODY
    with pytest.raises(ValueError):
        codec.encoded_length(2045)
    # per-stage sizes for a 20 ms / 16 kHz frame: 640 -> 2560 letters -> 2560 -> 2560 -> +16 tag
    assert len(codec.encode(hdr(), bytes(640))) == 2560


def test_cr06_codebook_collapse_is_real():
    """CR-06f — Classical layers collapse to a 16-entry codebook (documented weakness)

    Expected: Exactly 16 distinct letter pairs appear in the output

    Educational weakness: per direction the two classical layers act as a 16-entry nibble codebook."""
    layers = ClassicalLayers(WORKED)
    text = layers.encrypt(bytes(range(256)))
    assert len({text[i:i + 2] for i in range(0, len(text), 2)}) == 16


def _protectors():
    keys = derive_session_keys(os.urandom(32), new_session_salt(), new_session_salt(), b"SESSION1", bytes(32))
    ctx = random.Random(7).randbytes(32)  # deterministic transcript context (not a secret)
    return GcmProtector.for_role(keys, True, ctx), GcmProtector.for_role(keys, False, ctx)


def test_cr07_protector_round_trip_and_aad_binding():
    """CR-07a — GCM protector round trip and AAD/direction binding

    Expected: Ciphertext 2576 bytes and opens to the classical body; any changed header field (seq, flags,
    session id, type), a flipped ciphertext bit, or opening with the sender's own wrong-direction key raise InvalidTag"""
    src, dst = _protectors()
    h = hdr(seq=5, n=2560 + 16)
    ct = src.seal(h, b"A" * 2560)
    assert len(ct) == 2576 and dst.open(h, ct) == b"A" * 2560
    tampered = [hdr(seq=6, n=2576), hdr(seq=5, n=2576, flags=1), hdr(seq=5, n=2576, sid=b"SESSION2"),
                hdr(seq=5, n=2576, msg_type=MsgType.PING)]
    for h2 in tampered:  # any authenticated header field change is rejected
        with pytest.raises(InvalidTag):
            dst.open(h2, ct)
    bad = bytearray(ct)
    bad[100] ^= 0x01
    with pytest.raises(InvalidTag):
        dst.open(h, bytes(bad))
    with pytest.raises(InvalidTag):  # a frame sealed for S2D cannot be opened as D2S traffic by its own sender
        src.open(h, ct)


def test_cr08_tag_truncation_extension_and_short_body_rejected():
    """CR-08 — Tag-only, truncated-tag, extended and short bodies are rejected by the protector

    Expected: Bodies shorter than the 16-byte tag raise ValueError; a forged tag-only body, a truncated or
    extended ciphertext, a flipped tag bit, and a different session context all raise InvalidTag"""
    src, dst = _protectors()
    h = hdr(seq=9, n=2560 + 16)
    ct = src.seal(h, b"B" * 2560)
    for short in (b"", b"\x00", ct[:TAG_SIZE - 1]):
        with pytest.raises(ValueError, match="shorter than the GCM tag"):
            dst.open(hdr(seq=9, n=len(short)), short)
    rng = random.Random(8)
    forged_tag_only = rng.randbytes(TAG_SIZE)            # a 16-byte body is "empty plaintext + tag"
    tag_flip = bytearray(ct)
    tag_flip[-1] ^= 0x80
    for body in (forged_tag_only, ct[:-1], ct[:-TAG_SIZE] + ct[-TAG_SIZE + 1:], ct + b"\x00", bytes(tag_flip)):
        with pytest.raises(InvalidTag):
            dst.open(hdr(seq=9, n=len(body)), body)
    keys = derive_session_keys(os.urandom(32), new_session_salt(), new_session_salt(), b"SESSION1", bytes(32))
    other_ctx = GcmProtector.for_role(keys, False, random.Random(9).randbytes(32))
    with pytest.raises(InvalidTag):                       # same layout, different session key/context
        other_ctx.open(h, ct)
    assert dst.open(h, ct) == b"B" * 2560                 # the genuine frame still opens


def test_cr09_session_frame_limit_enforced():
    """CR-09 — The protector refuses to seal beyond the per-session frame limit (nonce space guard)

    Expected: seq = 2^32 - 1 seals and opens; seq = 2^32 and above raise SessionLimitReached"""
    src, dst = _protectors()
    assert MAX_FRAMES_PER_SESSION == 2**32
    last = hdr(seq=MAX_FRAMES_PER_SESSION - 1, n=4 + 16)
    assert dst.open(last, src.seal(last, b"ABCD")) == b"ABCD"
    for seq in (MAX_FRAMES_PER_SESSION, MAX_FRAMES_PER_SESSION + 1, 2**64 - 1):
        with pytest.raises(SessionLimitReached):
            src.seal(hdr(seq=seq, n=4 + 16), b"ABCD")


def test_cr07_crypto_package_is_independent():
    """CR-07b — Crypto package does not import network/audio/GUI layers

    Expected: No forbidden imports found"""
    pkg = Path(crypto_pkg.__file__).parent
    forbidden = ("securevoice.net", "securevoice.audio", "securevoice.app", "securevoice.gui",
                 "securevoice.testing", "socket", "PySide6", "sounddevice")
    bad = []
    for py in pkg.glob("*.py"):
        for node in ast.walk(ast.parse(py.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else (
                [("securevoice." + node.module.lstrip(".")) if node.level == 2 and node.module else (node.module or "")]
                if isinstance(node, ast.ImportFrom) else [])
            bad += [f"{py.name}: {n}" for n in names if any(n == f or n.startswith(f + ".") for f in forbidden)]
    assert bad == []

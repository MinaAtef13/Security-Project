"""Classical audio codec: PCM -> L0 encoding -> Affine25 -> Playfair5 (and exact inverse).

This is the PayloadCodec used by VoiceLink in secure mode. It is NOT a
security layer by itself: the channel wraps its output with AES-256-GCM
(crypto.protector.GcmProtector) and verifies the AES tag BEFORE decode() is
ever called. It refuses to be used on a channel without that protection
(VoiceLink checks `requires_protection`).
"""

from __future__ import annotations

from ..protocol.header import MAX_BODY, FrameHeader
from .aead import TAG_SIZE
from .affine25 import Affine25
from .codec25 import LETTERS_PER_BYTE, decode_letters, encode_bytes
from .keys import ClassicalParams
from .playfair5 import Playfair5

# Body = 4 * pcm + 16-byte tag must fit MAX_BODY (8192): pcm <= 2044 bytes per frame.
MAX_PCM_PER_FRAME = (MAX_BODY - TAG_SIZE) // LETTERS_PER_BYTE


class ClassicalLayers:
    """One direction's Affine + Playfair over the L0 encoding (also usable offline for teaching)."""

    def __init__(self, params: ClassicalParams) -> None:
        self.affine = Affine25(params.affine_key)
        self.playfair = Playfair5(matrix=params.playfair_matrix)

    def encrypt(self, pcm: bytes) -> str:
        return self.playfair.encrypt_pairs(self.affine.encrypt(encode_bytes(pcm)))

    def decrypt(self, text: str) -> bytes:
        return decode_letters(self.affine.decrypt(self.playfair.decrypt_pairs(text)))

    def __repr__(self) -> str:
        return "ClassicalLayers(<redacted>)"


class ClassicalAudioCodec:
    name = "affine25-playfair5"
    insecure = False
    requires_protection = True

    def __init__(self, tx_params: ClassicalParams, rx_params: ClassicalParams) -> None:
        self._tx = ClassicalLayers(tx_params)
        self._rx = ClassicalLayers(rx_params)

    def encoded_length(self, pcm_len: int) -> int:
        if pcm_len > MAX_PCM_PER_FRAME:
            raise ValueError(f"PCM frame of {pcm_len} bytes exceeds {MAX_PCM_PER_FRAME} (4x expansion + tag must fit 8192)")
        return LETTERS_PER_BYTE * pcm_len

    def encode(self, header: FrameHeader, pcm: bytes) -> bytes:
        self.encoded_length(len(pcm))
        return self._tx.encrypt(pcm).encode("ascii")

    def decode(self, header: FrameHeader, body: bytes) -> bytes:
        try:
            text = body.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("classical layer body is not ASCII") from exc
        return self._rx.decrypt(text)

    def __repr__(self) -> str:
        return "ClassicalAudioCodec(<redacted>)"

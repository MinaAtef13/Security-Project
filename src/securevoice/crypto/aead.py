"""L3: AES-256-GCM via pyca/cryptography's AESGCM (no hand-written AES or GCM).

Key 256 bit, nonce 96 bit, tag 128 bit (AESGCM default; it does not allow shorter tags).
decrypt() verifies the tag before returning anything: on any change to key,
nonce, ciphertext, tag or AAD it raises cryptography.exceptions.InvalidTag and
releases no plaintext (fail closed).
"""

from __future__ import annotations

import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32
NONCE_SIZE = 12
NONCE_PREFIX_SIZE = 4
TAG_SIZE = 16
MAX_COUNTER = 2**64 - 1

__all__ = ["AesGcm", "InvalidTag", "make_nonce", "KEY_SIZE", "NONCE_SIZE", "NONCE_PREFIX_SIZE", "TAG_SIZE"]


def make_nonce(prefix: bytes, counter: int) -> bytes:
    """Deterministic 96-bit IV: 32-bit fixed field (direction) || 64-bit invocation counter (seq)."""
    if len(prefix) != NONCE_PREFIX_SIZE:
        raise ValueError("nonce prefix must be 4 bytes")
    if not isinstance(counter, int) or not 0 <= counter <= MAX_COUNTER:
        raise ValueError("counter must be in 0..2^64-1")
    return bytes(prefix) + struct.pack(">Q", counter)


class AesGcm:
    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
            raise ValueError("AES-256-GCM requires a 32-byte key")
        self._aead = AESGCM(bytes(key))

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        if len(nonce) != NONCE_SIZE:
            raise ValueError("nonce must be 12 bytes")
        return self._aead.encrypt(nonce, plaintext, aad)

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        if len(nonce) != NONCE_SIZE:
            raise ValueError("nonce must be 12 bytes")
        return self._aead.decrypt(nonce, ciphertext, aad)

    def __repr__(self) -> str:
        return "AesGcm(<redacted>)"

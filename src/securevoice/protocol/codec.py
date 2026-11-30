"""Payload codec interface: how audio chunks become message bodies.

Phase 3 test harness: securevoice.testing.insecure_plaintext.InsecurePlaintextCodec.
Phase 4: the Affine -> Playfair -> AES-256-GCM codec implements the same
interface, using the packed header as AES-GCM associated data. The header is
built before the body (via encoded_length) precisely so it can be authenticated.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .header import FrameHeader


@runtime_checkable
class FrameProtector(Protocol):
    """Authenticated encryption of a whole frame body, keyed per session/direction.

    seal() is called with the final header (payload_len already includes `overhead`);
    open() must verify integrity and raise on ANY failure, returning nothing unauthenticated.
    Implemented by securevoice.crypto.protector.GcmProtector (AES-256-GCM).
    """

    overhead: int

    def seal(self, header: FrameHeader, plaintext: bytes) -> bytes: ...

    def open(self, header: FrameHeader, body: bytes) -> bytes: ...


@runtime_checkable
class PayloadCodec(Protocol):
    name: str
    insecure: bool

    def encoded_length(self, pcm_len: int) -> int: ...

    def encode(self, header: FrameHeader, pcm: bytes) -> bytes: ...

    def decode(self, header: FrameHeader, body: bytes) -> bytes: ...

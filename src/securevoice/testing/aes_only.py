"""BENCHMARK HARNESS ONLY: an identity payload codec, so a secure channel carries AES-256-GCM
protected PCM *without* the Affine/Playfair layers. It exists only to measure the cost of the
classical layers against an AES-only baseline (Phase 8, PM-2/PM-3).

It refuses construction without benchmark_only=True, the normal application never imports it
(test NT-11c), and the experiment that uses it runs on 127.0.0.1 only. The normal application
always uses all three layers (ClassicalAudioCodec + GcmProtector).
"""

from __future__ import annotations

from ..protocol.header import FrameHeader


class AesOnlyBenchCodec:
    name = "aes-only-BENCHMARK"
    insecure = False             # the channel's GcmProtector still encrypts and authenticates every frame
    requires_protection = True

    def __init__(self, *, benchmark_only: bool = False) -> None:
        if not benchmark_only:
            raise PermissionError("AesOnlyBenchCodec is a benchmark harness; pass benchmark_only=True")

    def encoded_length(self, pcm_len: int) -> int:
        return pcm_len

    def encode(self, header: FrameHeader, pcm: bytes) -> bytes:
        return pcm

    def decode(self, header: FrameHeader, body: bytes) -> bytes:
        return body

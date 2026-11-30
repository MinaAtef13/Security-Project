"""INSECURE plaintext payload codec: a temporary Phase 3 baseline for local testing.

Audio is sent WITHOUT encryption or authentication. It exists only so the TCP
and audio layers can be validated before the Phase 4 crypto codec exists.

Guards (enforced by securevoice.app.voice_link.enforce_insecure_policy):
- must be constructed with allow_insecure_plaintext=True;
- both link endpoints must be loopback, or (with the explicit lab flag) private
  LAN / link-local addresses;
- the live microphone is refused; only synthetic or WAV fixtures may be sent.
Normal application code never imports this module.
"""

from __future__ import annotations

from ..protocol.header import FrameHeader

BANNER = "*** INSECURE PLAINTEXT TEST MODE: audio is NOT encrypted. Synthetic/WAV fixtures only. ***"


class InsecurePlaintextCodec:
    name = "insecure-plaintext"
    insecure = True

    def __init__(self, *, allow_insecure_plaintext: bool = False) -> None:
        if allow_insecure_plaintext is not True:
            raise PermissionError("InsecurePlaintextCodec requires allow_insecure_plaintext=True (test harness only)")

    def encoded_length(self, pcm_len: int) -> int:
        return pcm_len

    def encode(self, header: FrameHeader, pcm: bytes) -> bytes:
        return bytes(pcm)

    def decode(self, header: FrameHeader, body: bytes) -> bytes:
        if len(body) != header.payload_len:
            raise ValueError("body length does not match header")
        return bytes(body)

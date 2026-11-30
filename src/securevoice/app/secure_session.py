"""SecureHandshake: session setup for Affine25 -> Playfair5 -> AES-256-GCM.

  1. Source -> HELLO (clear):      proto, suite, codec, build (version+content hash), audio format,
                                   salt_S (16 random bytes); a different build is refused (Phase 8, D4)
  2. Destination -> HELLO_ACK:     same fields, salt_D
  3. Both: transcript_hash = SHA-256(label || session_id || len||HELLO || len||HELLO_ACK)
           K_s2d, K_d2s = HKDF(master, salt_S||salt_D, label||dir||session_id||transcript_hash)
           install GcmProtector (AAD = header || transcript_hash)
  4. Both -> CONFIRM, sealed with AES-GCM:
           "SV-CONFIRM|" || role || transcript_hash || classical_fingerprint(bundle)
     Receiver: AES tag fails -> different AES key or tampered handshake -> abort.
               tag OK but classical fingerprint differs -> Affine/Playfair mismatch -> abort.
  5. Only after BOTH CONFIRMs verify is the channel marked confirmed; VoiceLink
     refuses to start before that, so no audio is accepted earlier.
No key material is ever transmitted. No forward secrecy (shared lab secret).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import time
from typing import Optional

from ..crypto.classical_codec import MAX_PCM_PER_FRAME, ClassicalAudioCodec
from ..crypto.keys import SALT_SIZE, KeyBundle, derive_session_keys, new_session_salt
from ..crypto.protector import GcmProtector
from ..net.channel import Message, MessageChannel, Role
from ..net.errors import ChannelClosedError, HandshakeError
from ..net.handshake import SessionContext
from ..protocol.header import MsgType
from ..version import version_string

PROTO = 2
SUITE = "AFFINE25-PLAYFAIR5-AES256GCM/v1"
CODEC_NAME = "affine25-playfair5+aes256gcm"
COMPARED_KEYS = ("proto", "suite", "codec", "build", "rate", "channels", "chunk_ms")
_CONFIRM_LABEL = b"SV-CONFIRM|"
_ROLE_TAG = {Role.SOURCE: b"S", Role.DESTINATION: b"D"}


def _encode(params: dict) -> bytes:
    return json.dumps(params, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode(body: bytes) -> dict:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandshakeError(f"malformed handshake body: {exc}") from exc
    if not isinstance(value, dict):
        raise HandshakeError("handshake body must be a JSON object")
    return value


def _salt(params: dict) -> bytes:
    try:
        salt = bytes.fromhex(params["salt"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HandshakeError("peer HELLO has no valid salt") from exc
    if len(salt) != SALT_SIZE:
        raise HandshakeError("peer salt must be 16 bytes")
    return salt


def transcript_hash(session_id: bytes, hello: bytes, hello_ack: bytes) -> bytes:
    h = hashlib.sha256(b"SecureVoice v2 transcript|" + session_id)
    for part in (hello, hello_ack):
        h.update(struct.pack(">I", len(part)) + part)
    return h.digest()


def codec_for_role(bundle: KeyBundle, role: Role) -> ClassicalAudioCodec:
    """Source transmits with the s2d parameters and receives with d2s (and vice versa)."""
    if role is Role.SOURCE:
        return ClassicalAudioCodec(bundle.s2d, bundle.d2s)
    return ClassicalAudioCodec(bundle.d2s, bundle.s2d)


class SecureHandshake:
    def __init__(self, bundle: KeyBundle, rate: int, channels: int, chunk_ms: int, timeout: float = 5.0) -> None:
        pcm_per_chunk = rate * channels * 2 * chunk_ms // 1000
        if pcm_per_chunk > MAX_PCM_PER_FRAME:
            raise HandshakeError(
                f"audio chunk of {pcm_per_chunk} B exceeds {MAX_PCM_PER_FRAME} B (4x encoding + 16 B tag must fit 8192 B)"
            )
        self.bundle = bundle
        self.timeout = timeout
        self._base = {"proto": PROTO, "suite": SUITE, "codec": CODEC_NAME, "build": version_string(),
                      "rate": rate, "channels": channels, "chunk_ms": chunk_ms}

    def _expect(self, channel: MessageChannel, msg_type: MsgType) -> Message:
        try:
            msg: Optional[Message] = channel.receive(timeout=self.timeout)
        except ChannelClosedError as exc:
            raise HandshakeError(f"link closed during handshake: {exc}") from exc
        if msg is None:
            raise HandshakeError(f"timeout waiting for {msg_type.name}")
        if msg.header.msg_type is not msg_type:
            raise HandshakeError(f"expected {msg_type.name}, got {msg.header.msg_type.name}")
        return msg

    def _compare(self, peer: dict) -> None:
        diffs = {k: (self._base.get(k), peer.get(k)) for k in COMPARED_KEYS if self._base.get(k) != peer.get(k)}
        if "build" in diffs:
            local, other = diffs["build"]
            raise HandshakeError(f"software build mismatch (local {local}, peer {other}): install the same "
                                 "SecureVoice release package on every laptop")
        if diffs:
            raise HandshakeError("parameter mismatch (local, peer): " + ", ".join(f"{k}={v}" for k, v in diffs.items()))

    def _await_confirm(self, channel: MessageChannel, failures_before: int) -> bytes:
        deadline = time.monotonic() + self.timeout
        auth_error = ("key confirmation failed: peer CONFIRM did not authenticate "
                      "(different AES key / key bundle, or the handshake was tampered with)")
        while time.monotonic() < deadline:
            if channel.stats.auth_failures > failures_before:
                raise HandshakeError(auth_error)
            try:
                msg = channel.receive(timeout=0.05)
            except ChannelClosedError as exc:
                if channel.stats.auth_failures > failures_before:  # the real cause, not the disconnect
                    raise HandshakeError(auth_error) from exc
                raise HandshakeError(f"link closed during key confirmation: {exc}") from exc
            if msg is None:
                continue
            if msg.header.msg_type is not MsgType.CONFIRM:
                raise HandshakeError(f"expected CONFIRM, got {msg.header.msg_type.name}")
            return msg.body
        raise HandshakeError("timeout waiting for CONFIRM")

    def perform(self, channel: MessageChannel) -> SessionContext:
        if not channel.secure:
            raise HandshakeError("SecureHandshake requires a channel created with secure=True")
        my_salt = new_session_salt()
        params = dict(self._base, salt=my_salt.hex())
        if channel.role is Role.SOURCE:
            session_id = os.urandom(8)
            channel.lock_session(session_id)
            hello = _encode(params)
            channel.send(MsgType.HELLO, hello)
            ack = self._expect(channel, MsgType.HELLO_ACK).body
            peer = _decode(ack)
            self._compare(peer)
            salt_s, salt_d = my_salt, _salt(peer)
        else:
            msg = self._expect(channel, MsgType.HELLO)
            session_id = msg.header.session_id
            channel.lock_session(session_id)
            hello = msg.body
            peer = _decode(hello)
            ack = _encode(params)
            channel.send(MsgType.HELLO_ACK, ack)  # answer even on mismatch so the source learns it too
            self._compare(peer)
            salt_s, salt_d = _salt(peer), my_salt

        th = transcript_hash(session_id, hello, ack)
        keys = derive_session_keys(self.bundle.master_key, salt_s, salt_d, session_id, th)
        failures_before = channel.stats.auth_failures
        channel.install_protector(GcmProtector.for_role(keys, channel.role is Role.SOURCE, th))
        classical_fp = self.bundle.classical_fingerprint()
        channel.send(MsgType.CONFIRM, _CONFIRM_LABEL + _ROLE_TAG[channel.role] + th + classical_fp)

        body = self._await_confirm(channel, failures_before)
        peer_role = Role.DESTINATION if channel.role is Role.SOURCE else Role.SOURCE
        expected_prefix = _CONFIRM_LABEL + _ROLE_TAG[peer_role]
        if len(body) != len(expected_prefix) + 64 or not body.startswith(expected_prefix):
            raise HandshakeError("malformed CONFIRM")
        if not hmac.compare_digest(body[len(expected_prefix):len(expected_prefix) + 32], th):
            raise HandshakeError("CONFIRM transcript mismatch")
        if not hmac.compare_digest(body[-32:], classical_fp):
            raise HandshakeError("key confirmation failed: classical parameter mismatch "
                                 "(Affine/Playfair settings differ between the endpoints' key bundles)")
        channel.mark_confirmed()
        return SessionContext(session_id, params, peer, extra={"transcript_hash": th.hex()})

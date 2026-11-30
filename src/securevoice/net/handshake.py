"""Session setup hook. Phase 3: ParameterHandshake agrees on protocol + audio format + codec.

The source picks a random session id and sends HELLO; the destination adopts it,
answers HELLO_ACK with its own parameters, and both sides compare. Phase 4
replaces this with an authenticated handshake implementing the same
perform(channel) -> SessionContext contract.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Optional, Protocol

from ..protocol.header import MsgType
from .channel import Message, MessageChannel, Role
from .errors import HandshakeError

COMPARED_KEYS = ("proto", "rate", "channels", "chunk_ms", "codec")


@dataclass
class SessionContext:
    session_id: bytes
    local_params: dict
    peer_params: dict
    extra: dict = field(default_factory=dict)


class Handshake(Protocol):
    def perform(self, channel: MessageChannel) -> SessionContext: ...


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


class ParameterHandshake:
    def __init__(self, params: dict, timeout: float = 5.0) -> None:
        missing = [k for k in COMPARED_KEYS if k not in params]
        if missing:
            raise ValueError(f"handshake params missing {missing}")
        self.params = dict(params)
        self.timeout = timeout

    def _expect(self, channel: MessageChannel, msg_type: MsgType) -> Message:
        msg: Optional[Message] = channel.receive(timeout=self.timeout)
        if msg is None:
            raise HandshakeError(f"timeout waiting for {msg_type.name}")
        if msg.header.msg_type is not msg_type:
            raise HandshakeError(f"expected {msg_type.name}, got {msg.header.msg_type.name}")
        return msg

    def perform(self, channel: MessageChannel) -> SessionContext:
        if channel.role is Role.SOURCE:
            session_id = os.urandom(8)
            channel.lock_session(session_id)
            channel.send(MsgType.HELLO, _encode(self.params))
            peer = _decode(self._expect(channel, MsgType.HELLO_ACK).body)
        else:
            hello = self._expect(channel, MsgType.HELLO)
            session_id = hello.header.session_id
            channel.lock_session(session_id)
            peer = _decode(hello.body)
            channel.send(MsgType.HELLO_ACK, _encode(self.params))  # always answer so the source sees a mismatch too
        diffs = {k: (self.params.get(k), peer.get(k)) for k in COMPARED_KEYS if self.params.get(k) != peer.get(k)}
        if diffs:
            raise HandshakeError("parameter mismatch (local, peer): " + ", ".join(f"{k}={v}" for k, v in diffs.items()))
        return SessionContext(session_id, dict(self.params), peer)

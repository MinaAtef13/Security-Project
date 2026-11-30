"""TCP transport: connections, listener/connector, message channel, handshake hook.

Independent of cryptography, audio and GUI (enforced by tests/unit/net/test_net_guards.py).
"""

from .channel import ChannelStats, Message, MessageChannel, Role
from .connection import Connection, ConnStats, ConnStatus
from .endpoints import Listener, configure_socket, connect, validate_host, validate_port
from .errors import ChannelClosedError, ConnectionClosedError, HandshakeError, NetError, SendQueueFull
from .handshake import ParameterHandshake, SessionContext

__all__ = [
    "Connection", "ConnStatus", "ConnStats", "Listener", "connect", "configure_socket", "validate_host",
    "validate_port", "MessageChannel", "Message", "Role", "ChannelStats", "ParameterHandshake",
    "SessionContext", "NetError", "ConnectionClosedError", "ChannelClosedError", "SendQueueFull",
    "HandshakeError",
]

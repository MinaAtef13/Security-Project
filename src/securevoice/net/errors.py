"""Network-layer exceptions."""


class NetError(Exception):
    """Base class for network errors (also used for connect/listen failures)."""


class ConnectionClosedError(NetError):
    """The connection is closed or failed; carries the close reason."""


class SendQueueFull(NetError):
    """A blocking send could not enqueue within its timeout."""


class ChannelClosedError(ConnectionClosedError):
    """The message channel has no more messages and the link is closed."""


class HandshakeError(NetError):
    """Peers could not agree on protocol/session parameters."""

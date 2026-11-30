"""Audio-specific exceptions."""


class AudioError(Exception):
    """Base class for all audio errors."""


class AudioDeviceError(AudioError):
    """A device is missing, unusable, or the audio backend is unavailable."""


class AudioFormatError(AudioError):
    """Sample rate, channels, sample width or buffer length is invalid or unsupported."""


class AudioStateError(AudioError):
    """An operation is not allowed in the stream's current lifecycle state."""

"""Audio module: capture, playback, WAV I/O, buffering and synthetic signals.

This package is deliberately independent of networking, encryption and GUI
code (enforced by tests/unit/audio/test_independence.py).
"""

from .base import AudioSink, AudioSource, AudioStats, StreamState
from .buffers import BoundedChunkQueue, PlaybackBuffer
from .devices import DEFAULT_HOSTAPI_PREFERENCE, DeviceInfo, StreamSettings, describe_devices, list_devices, select_stream_settings
from .engine import DuplexSession, pump
from .errors import AudioDeviceError, AudioError, AudioFormatError, AudioStateError
from .format import DEFAULT_FORMAT, AudioFormat
from .sources import MemorySink, MemorySource
from .streams import MicrophoneSource, SpeakerSink
from .wavio import WavFileSink, WavFileSource, WavInfo, load_wav, read_wav, write_wav

__all__ = [
    "AudioFormat", "DEFAULT_FORMAT", "AudioSource", "AudioSink", "AudioStats", "StreamState",
    "BoundedChunkQueue", "PlaybackBuffer", "DeviceInfo", "StreamSettings", "DEFAULT_HOSTAPI_PREFERENCE",
    "list_devices", "describe_devices", "select_stream_settings", "MicrophoneSource", "SpeakerSink",
    "MemorySource", "MemorySink", "WavFileSource", "WavFileSink", "WavInfo", "read_wav", "load_wav",
    "write_wav", "pump", "DuplexSession", "AudioError", "AudioDeviceError", "AudioFormatError",
    "AudioStateError",
]

"""Fake sounddevice backend so lifecycle tests run without audio hardware."""

from __future__ import annotations

from types import SimpleNamespace

import pytest


class FakePortAudioError(Exception):
    pass


class FakeFlags:
    def __init__(self, **flags):
        self.input_overflow = flags.get("input_overflow", False)
        self.output_underflow = flags.get("output_underflow", False)

    def __bool__(self):
        return self.input_overflow or self.output_underflow


class FakeWasapiSettings:
    def __init__(self, exclusive=False, auto_convert=False):
        self.exclusive = exclusive
        self.auto_convert = auto_convert


class FakeStream:
    def __init__(self, kind, **kw):
        self.kind = kind
        self.kw = kw
        self.callback = kw["callback"]
        self.finished_callback = kw.get("finished_callback")
        self.active = False
        self.closed = False
        self.start_calls = 0
        self.latency = 0.0
        self.fail_on_start = False

    def start(self):
        if self.closed:
            raise FakePortAudioError("stream closed")
        if self.fail_on_start:
            raise FakePortAudioError("device busy")
        self.start_calls += 1
        self.active = True

    def stop(self, *a, **k):
        if self.active:
            self.active = False
            if self.finished_callback:
                self.finished_callback()

    def close(self, *a, **k):
        self.stop()
        self.closed = True

    # --- test helpers: simulate PortAudio callbacks ---
    def feed(self, data: bytes, status=None):
        frames = len(data) // (2 * self.kw["channels"])
        self.callback(data, frames, None, status or FakeFlags())

    def pull(self, nbytes: int, status=None) -> bytes:
        out = bytearray(nbytes)
        self.callback(out, nbytes // (2 * self.kw["channels"]), None, status or FakeFlags())
        return bytes(out)

    def device_lost(self):
        self.active = False
        if self.finished_callback:
            self.finished_callback()


class FakeBackend:
    """Two physical devices exposed through MME and WASAPI (like Windows)."""

    PortAudioError = FakePortAudioError
    WasapiSettings = FakeWasapiSettings

    def __init__(self):
        self.hostapis = [
            {"name": "MME", "default_input_device": 0, "default_output_device": 1},
            {"name": "Windows WASAPI", "default_input_device": 2, "default_output_device": 3},
        ]
        # WASAPI devices only accept their native 48 kHz unless auto_convert is requested.
        self.devices = [
            {"name": "Microphone Array (Realtek)", "hostapi": 0, "max_input_channels": 2, "max_output_channels": 0, "default_samplerate": 44100.0},
            {"name": "Speakers (Realtek)", "hostapi": 0, "max_input_channels": 0, "max_output_channels": 2, "default_samplerate": 44100.0},
            {"name": "Microphone Array (Realtek(R) Audio)", "hostapi": 1, "max_input_channels": 2, "max_output_channels": 0, "default_samplerate": 48000.0},
            {"name": "Speakers (Realtek(R) Audio)", "hostapi": 1, "max_input_channels": 0, "max_output_channels": 2, "default_samplerate": 48000.0},
        ]
        self.default = SimpleNamespace(device=(0, 1))
        self.streams: list[FakeStream] = []
        self.reject_all = False

    def query_hostapis(self):
        return self.hostapis

    def query_devices(self):
        return [dict(d, index=i) for i, d in enumerate(self.devices)]

    def _check(self, kind, device, channels, dtype, samplerate, extra_settings):
        d = self.devices[device]
        if self.reject_all:
            raise FakePortAudioError("Invalid sample rate")
        if d["max_input_channels" if kind == "input" else "max_output_channels"] < channels:
            raise FakePortAudioError("Invalid number of channels")
        if self.hostapis[d["hostapi"]]["name"] == "Windows WASAPI":
            if samplerate != d["default_samplerate"] and not getattr(extra_settings, "auto_convert", False):
                raise FakePortAudioError("Invalid sample rate")

    def check_input_settings(self, device=None, channels=None, dtype=None, extra_settings=None, samplerate=None):
        self._check("input", device, channels, dtype, samplerate, extra_settings)

    def check_output_settings(self, device=None, channels=None, dtype=None, extra_settings=None, samplerate=None):
        self._check("output", device, channels, dtype, samplerate, extra_settings)

    def RawInputStream(self, **kw):
        s = FakeStream("input", **kw)
        self.streams.append(s)
        return s

    def RawOutputStream(self, **kw):
        s = FakeStream("output", **kw)
        self.streams.append(s)
        return s


@pytest.fixture
def backend():
    return FakeBackend()


@pytest.fixture
def flags():
    return FakeFlags

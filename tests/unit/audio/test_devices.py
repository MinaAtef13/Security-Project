"""AU-07: device discovery and format negotiation (fake backend, no hardware)."""

import pytest

from securevoice.audio import AudioDeviceError, AudioFormat, AudioFormatError, list_devices, select_stream_settings
from securevoice.audio.devices import describe_devices

FMT = AudioFormat()


def test_au07_list_and_describe(backend):
    """AU-07a — Device listing and description (fake PortAudio backend)

    Expected: Host APIs listed as MME, MME, WASAPI, WASAPI; description names the Realtek speakers"""
    devs = list_devices(backend)
    assert [d.hostapi for d in devs] == ["MME", "MME", "Windows WASAPI", "Windows WASAPI"]
    assert "Speakers (Realtek(R) Audio)" in describe_devices(backend)


def test_au07_default_prefers_wasapi_with_auto_convert(backend):
    """AU-07b — Default device selection prefers WASAPI with auto-convert

    Expected: Input = WASAPI device 2 with auto_convert=True; output = device 3"""
    s = select_stream_settings(FMT, "input", backend=backend)
    assert s.hostapi == "Windows WASAPI" and s.device == 2
    assert s.extra_settings.auto_convert is True
    o = select_stream_settings(FMT, "output", backend=backend)
    assert o.device == 3


def test_au07_falls_back_to_mme_when_wasapi_rejects(backend, monkeypatch):
    """AU-07c — Falls back to MME when WASAPI rejects 16 kHz mono

    Expected: Selected host API is MME, device 0"""
    class NoAutoConvert:
        def __init__(self, exclusive=False):
            self.auto_convert = False
    backend.WasapiSettings = NoAutoConvert  # emulate a driver/version without auto_convert
    s = select_stream_settings(FMT, "input", backend=backend)
    assert s.hostapi == "MME" and s.device == 0


def test_au07_select_by_name_and_index(backend):
    """AU-07d — Select devices by name substring, index and host-API filter

    Expected: 'speakers' -> device 3, index 1 -> device 1, 'MICROPHONE' on MME -> device 0"""
    assert select_stream_settings(FMT, "output", "speakers", backend=backend).device == 3
    assert select_stream_settings(FMT, "output", 1, backend=backend).device == 1
    assert select_stream_settings(FMT, "input", "MICROPHONE", ["MME"], backend=backend).device == 0


def test_au07_unavailable_devices(backend):
    """AU-07e — Missing devices and channel counts are reported clearly

    Expected: AudioDeviceError naming 'no input device matching', 'no audio device with index' and 'output channel'"""
    with pytest.raises(AudioDeviceError, match="no input device matching"):
        select_stream_settings(FMT, "input", "usb headset", backend=backend)
    with pytest.raises(AudioDeviceError, match="no audio device with index"):
        select_stream_settings(FMT, "input", 42, backend=backend)
    with pytest.raises(AudioDeviceError, match="output channel"):
        select_stream_settings(FMT, "output", 0, backend=backend)  # a microphone


def test_au07_mismatched_format_reports_attempts(backend):
    """AU-07f — Unsupported format lists every attempted configuration

    Expected: AudioFormatError text contains 'Tried:' and '48000 Hz'"""
    backend.reject_all = True
    with pytest.raises(AudioFormatError) as exc:
        select_stream_settings(FMT, "input", backend=backend)
    assert "Tried:" in str(exc.value) and "48000 Hz" in str(exc.value)

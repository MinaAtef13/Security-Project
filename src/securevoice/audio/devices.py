"""Device discovery and stream-setting selection on top of sounddevice/PortAudio.

The backend is injectable: production code uses the real `sounddevice` module,
tests pass a fake object with the same small API surface.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Sequence, Union

from .errors import AudioDeviceError, AudioFormatError
from .format import AudioFormat

DeviceSpec = Union[None, int, str]
# Windows preference: WASAPI (low latency; auto_convert lets it accept 16 kHz in
# shared mode), then MME (Windows resamples; higher latency), then DirectSound.
DEFAULT_HOSTAPI_PREFERENCE: tuple[str, ...] = ("Windows WASAPI", "MME", "Windows DirectSound")


def get_backend() -> Any:
    try:
        import sounddevice  # noqa: PLC0415 - imported lazily so tests never need PortAudio
    except (ImportError, OSError) as exc:
        raise AudioDeviceError(f"audio backend unavailable: {exc}") from exc
    return sounddevice


@dataclass(frozen=True)
class DeviceInfo:
    index: int
    name: str
    hostapi: str
    max_input_channels: int
    max_output_channels: int
    default_samplerate: float

    def channels_for(self, kind: str) -> int:
        return self.max_input_channels if kind == "input" else self.max_output_channels


@dataclass(frozen=True)
class StreamSettings:
    device: int
    device_name: str
    hostapi: str
    extra_settings: Any = None

    def __str__(self) -> str:
        extra = " +auto_convert" if self.extra_settings is not None else ""
        return f"[{self.device}] {self.device_name} via {self.hostapi}{extra}"


def _check_kind(kind: str) -> None:
    if kind not in ("input", "output"):
        raise ValueError("kind must be 'input' or 'output'")


def list_devices(backend: Any = None) -> list[DeviceInfo]:
    backend = backend or get_backend()
    try:
        hostapis = backend.query_hostapis()
        devices = backend.query_devices()
    except Exception as exc:
        raise AudioDeviceError(f"could not query audio devices: {exc}") from exc
    return [
        DeviceInfo(
            index=int(d.get("index", i)),
            name=str(d["name"]),
            hostapi=str(hostapis[d["hostapi"]]["name"]),
            max_input_channels=int(d["max_input_channels"]),
            max_output_channels=int(d["max_output_channels"]),
            default_samplerate=float(d["default_samplerate"]),
        )
        for i, d in enumerate(devices)
    ]


def describe_devices(backend: Any = None) -> str:
    lines = [f"{'idx':>3}  {'in':>2} {'out':>3}  {'default Hz':>10}  {'host API':<20} name"]
    for d in list_devices(backend):
        lines.append(
            f"{d.index:>3}  {d.max_input_channels:>2} {d.max_output_channels:>3}  "
            f"{d.default_samplerate:>10.0f}  {d.hostapi:<20} {d.name}"
        )
    return "\n".join(lines)


def _wasapi_settings(backend: Any) -> Any:
    try:
        return backend.WasapiSettings(auto_convert=True)
    except TypeError:  # very old sounddevice without auto_convert
        return backend.WasapiSettings()
    except AttributeError:
        return None


def _hostapi_default(backend: Any, hostapi_name: str, kind: str) -> Optional[int]:
    for api in backend.query_hostapis():
        if api["name"] == hostapi_name:
            idx = api["default_input_device" if kind == "input" else "default_output_device"]
            return idx if idx is not None and idx >= 0 else None
    return None


def _rank(hostapi: str, preference: Sequence[str]) -> int:
    return preference.index(hostapi) if hostapi in preference else len(preference)


def _candidates(fmt: AudioFormat, kind: str, device: DeviceSpec, preference: Sequence[str], backend: Any) -> list[DeviceInfo]:
    devices = list_devices(backend)
    capable = [d for d in devices if d.channels_for(kind) >= fmt.channels]
    if isinstance(device, bool):
        raise AudioDeviceError("device must be None, an index or a name")
    if isinstance(device, int):
        match = [d for d in devices if d.index == device]
        if not match:
            raise AudioDeviceError(f"no audio device with index {device}")
        if match[0].channels_for(kind) < fmt.channels:
            raise AudioDeviceError(
                f"device [{device}] {match[0].name} has {match[0].channels_for(kind)} {kind} channel(s); "
                f"{fmt.channels} needed"
            )
        return match
    if isinstance(device, str):
        needle = device.casefold().strip()
        match = [d for d in capable if needle in d.name.casefold()]
        if not match:
            names = sorted({d.name for d in capable})
            raise AudioDeviceError(f"no {kind} device matching {device!r}; available: {names}")
        return sorted(match, key=lambda d: (_rank(d.hostapi, preference), d.index))
    # device is None: the default device of each preferred host API, then the global default.
    by_index = {d.index: d for d in capable}
    ordered: list[DeviceInfo] = []
    for api in preference:
        idx = _hostapi_default(backend, api, kind)
        if idx in by_index and by_index[idx] not in ordered:
            ordered.append(by_index[idx])
    try:
        default_pair = backend.default.device
        default_idx = default_pair[0 if kind == "input" else 1]
    except Exception:
        default_idx = None
    if default_idx in by_index and by_index[default_idx] not in ordered:
        ordered.append(by_index[default_idx])
    if not ordered:
        raise AudioDeviceError(f"no default {kind} device with {fmt.channels} channel(s) is available")
    return ordered


def select_stream_settings(
    fmt: AudioFormat,
    kind: str,
    device: DeviceSpec = None,
    hostapi_preference: Sequence[str] = DEFAULT_HOSTAPI_PREFERENCE,
    backend: Any = None,
) -> StreamSettings:
    """Pick the first candidate device that accepts the format, or explain why none does."""
    _check_kind(kind)
    backend = backend or get_backend()
    check = backend.check_input_settings if kind == "input" else backend.check_output_settings
    attempts: list[str] = []
    for cand in _candidates(fmt, kind, device, hostapi_preference, backend):
        extra = _wasapi_settings(backend) if "WASAPI" in cand.hostapi else None
        try:
            check(device=cand.index, channels=fmt.channels, dtype="int16",
                  samplerate=fmt.sample_rate, extra_settings=extra)
        except Exception as exc:  # PortAudioError or ValueError from sounddevice
            attempts.append(f"[{cand.index}] {cand.name} ({cand.hostapi}, default "
                            f"{cand.default_samplerate:.0f} Hz): {exc}")
            continue
        return StreamSettings(cand.index, cand.name, cand.hostapi, extra)
    raise AudioFormatError(
        f"no {kind} device accepted {fmt}. Tried: " + "; ".join(attempts)
        + ". Try another device/host API or a sample rate the device supports."
    )

"""Qt-free controllers used by the GUI (and testable without it).

EndpointController runs listen/connect, the secure handshake, the audio link and a
monitor in worker threads; it reports through plain callbacks (the GUI bridges them
to Qt signals). It never logs or exposes key material. RelayController wraps the
keyless LabRelay.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Callable, Optional

import numpy as np

from ..audio import (
    AudioError,
    AudioFormat,
    MemorySource,
    MicrophoneSource,
    SpeakerSink,
    WavFileSink,
    WavFileSource,
)
from ..audio import synthetic as syn
from ..audio.base import AudioStats, StreamState
from ..crypto.keys import KeyBundle, KeyBundleError, generate_bundle, load_bundle, save_bundle
from ..lab.attacks import AttackSpec
from ..lab.relay import LabRelay, RelayConfig
from ..net import HandshakeError, Listener, MessageChannel, NetError, Role, connect, validate_port
from ..net.errors import ChannelClosedError
from ..perf.recorder import MetricsRecorder
from ..version import version_string
from .secure_session import SecureHandshake, codec_for_role
from .voice_link import VoiceLink

log = logging.getLogger("securevoice.app")
Callback = Optional[Callable[..., None]]


class SessionState(Enum):
    IDLE = "Idle"
    LISTENING = "Listening"
    CONNECTING = "Connecting"
    HANDSHAKING = "Handshaking"
    SECURE = "Secure"
    CLOSING = "Disconnecting"
    CLOSED = "Closed"
    FAILED = "Failed"


@dataclass
class EndpointConfig:
    role: str = "destination"
    lan: bool = False
    bind_host: str = "127.0.0.1"
    bind_port: int = 50020
    remote_host: str = "127.0.0.1"
    remote_port: int = 50020
    rate: int = 16000
    channels: int = 1
    chunk_ms: int = 20

    def validate(self, action: str) -> dict[str, str]:
        """Field -> message for the inputs the chosen action uses."""
        errors: dict[str, str] = {}
        host_field, port_field = ("bind_host", "bind_port") if action == "listen" else ("remote_host", "remote_port")
        host, port = getattr(self, host_field), getattr(self, port_field)
        try:
            ip = ipaddress.ip_address(host)
            if ip.version != 4:
                errors[host_field] = "Use an IPv4 address."
            elif not self.lan and not ip.is_loopback:
                errors[host_field] = "Localhost mode only allows 127.0.0.1. Switch to LAN lab mode for other addresses."
            elif self.lan and ip.is_unspecified:
                errors[host_field] = "Choose a specific lab interface instead of 0.0.0.0."
            elif self.lan and not (ip.is_private or ip.is_link_local or ip.is_loopback):
                errors[host_field] = "Use a private or link-local lab address."
        except ValueError:
            errors[host_field] = "Enter an IPv4 address like 192.168.1.20."
        try:
            validate_port(port, allow_zero=(action == "listen"))
        except ValueError:
            errors[port_field] = "Port must be 1 to 65535."
        try:
            AudioFormat(self.rate, self.channels, self.chunk_ms)
        except AudioError as exc:
            errors["format"] = str(exc)
        return errors


@dataclass
class AudioConfig:
    input_kind: str = "wav"          # mic | wav | synth
    input_device: object = None
    input_wav: Optional[str] = None
    synth: str = "speech"
    output_kind: str = "none"        # speaker | wav | none
    output_device: object = None
    output_wav: Optional[str] = None


class NullSink:
    """Discards received audio (still counted); used when no output is chosen."""

    def __init__(self, fmt: AudioFormat) -> None:
        self.fmt, self.stats, self.state = fmt, AudioStats(), StreamState.CREATED

    def start(self): self.state = StreamState.RUNNING
    def stop(self): self.state = StreamState.STOPPED
    def close(self): self.state = StreamState.CLOSED

    def write_chunk(self, data: bytes) -> None:
        self.stats.chunks += 1
        self.stats.bytes += len(data)


def _peak(data: bytes) -> float:
    if len(data) < 2:
        return 0.0
    s = np.frombuffer(data[: len(data) // 2 * 2], dtype="<i2")
    return float(np.abs(s.astype(np.int32)).max()) / 32768.0 if s.size else 0.0


class TapSource:
    """Wraps a source: records per-chunk peak levels and implements mute (sends silence)."""

    def __init__(self, inner, levels: deque) -> None:
        self.inner, self.fmt, self.levels, self.muted = inner, inner.fmt, levels, False

    def start(self): self.inner.start()
    def stop(self): self.inner.stop()
    def close(self): self.inner.close()

    @property
    def at_end(self): return self.inner.at_end

    def read_chunk(self, timeout=None):
        chunk = self.inner.read_chunk(timeout)
        if chunk is not None:
            if self.muted:
                chunk = bytes(len(chunk))
            self.levels.append(_peak(chunk))
        return chunk


class TapSink:
    """Wraps a sink: software volume (with clipping), mute, and level recording."""

    def __init__(self, inner, levels: deque) -> None:
        self.inner, self.fmt, self.levels = inner, inner.fmt, levels
        self.gain, self.muted = 1.0, False

    def start(self): self.inner.start()
    def stop(self): self.inner.stop()
    def close(self): self.inner.close()

    def write_chunk(self, data: bytes) -> None:
        if self.muted:
            data = bytes(len(data))
        elif self.gain != 1.0:
            s = np.frombuffer(data, dtype="<i2").astype(np.float32) * self.gain
            data = np.clip(np.round(s), -32768, 32767).astype("<i2").tobytes()
        self.levels.append(_peak(data))
        self.inner.write_chunk(data)


def explain_failure(exc: BaseException, channel: Optional[MessageChannel] = None) -> str:
    text = str(exc)
    if "classical parameter mismatch" in text:
        return ("Key confirmation failed: the Affine/Playfair settings differ. Load the same key bundle on both "
                "endpoints and compare the fingerprints.")
    if "key confirmation failed" in text:
        return ("Key confirmation failed: the peer uses a different key bundle, or the handshake was altered in "
                "transit. Compare the fingerprints on both endpoints.")
    if "software build mismatch" in text:
        return ("The two laptops run different SecureVoice builds. Install the same release package on both "
                f"(see the build shown in each window title). Details: {text.split('(', 1)[-1].rstrip(')')}")
    if "parameter mismatch" in text:
        return f"The peer uses a different protocol or audio format ({text.split(': ', 1)[-1]}). Use the same settings on both."
    if "timeout waiting" in text and channel is not None and channel.stats.direction_errors:
        return "Both endpoints chose the same role. Set one to Source and the other to Destination."
    if "timeout waiting" in text:
        return "The peer didn't answer the handshake in time. Check that it runs SecureVoice with a key bundle loaded."
    if "could not connect" in text:
        return f"{text}. Start the listener first, then check the address, port and firewall."
    if "cannot listen" in text:
        return f"{text}. The port may be in use; choose another port or close the other program."
    return text


class EndpointController:
    def __init__(self, on_state: Callback = None, on_alert: Callback = None, log_name: str = "securevoice.endpoint") -> None:
        self.log = logging.getLogger(log_name)  # per-endpoint logger: its log view shows only its own evidence
        self._on_state = on_state or (lambda state, detail: None)
        self._on_alert = on_alert or (lambda level, text: None)
        self.bundle: Optional[KeyBundle] = None
        self.bundle_path: Optional[str] = None
        self.state = SessionState.IDLE
        self.detail = ""
        self.config: Optional[EndpointConfig] = None
        self.channel: Optional[MessageChannel] = None
        self.session_id: Optional[str] = None
        self.listen_address: Optional[tuple] = None
        self.session_started: Optional[float] = None
        self.link: Optional[VoiceLink] = None
        self._tap_src: Optional[TapSource] = None
        self._tap_sink: Optional[TapSink] = None
        self.tx_levels: deque = deque(maxlen=250)
        self.rx_levels: deque = deque(maxlen=250)
        self._stop = threading.Event()
        self._worker: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self._prev = {"auth_failures": 0, "seq_rejects": 0, "seq_gaps": 0, "decode_errors": 0}
        self._volume, self._mic_muted, self._play_muted = 1.0, False, False

    # ----------------------------------------------------------------- keys
    def load_bundle(self, path: str) -> str:
        self.bundle = load_bundle(path)
        self.bundle_path = path
        return self.bundle.fingerprint

    def create_bundle(self, path: str, overwrite: bool = False) -> str:
        b = generate_bundle()
        save_bundle(path, b, overwrite=overwrite)
        self.bundle, self.bundle_path = b, path
        return b.fingerprint

    def educational_parameters(self) -> list[str]:
        """Classical parameters for teaching, shown only on request at an endpoint; never logged."""
        if self.bundle is None:
            return []
        out = []
        for name in ("s2d", "d2s"):
            p = self.bundle.params_for(name)
            rows = " ".join(p.playfair_matrix[i:i + 5] for i in range(0, 25, 5))
            out.append(f"{name.upper()}: Affine a={p.affine_a}, b={p.affine_b}; Playfair {rows}")
        return out

    # -------------------------------------------------------------- session
    def _set_state(self, state: SessionState, detail: str = "") -> None:
        self.state, self.detail = state, detail
        self.log.info("state %s %s", state.value, detail)
        self._on_state(state, detail)

    def _alert(self, level: str, text: str) -> None:
        self.log.warning("alert [%s] %s", level, text)
        self._on_alert(level, text)

    @property
    def busy(self) -> bool:
        return self._worker is not None and self._worker.is_alive()

    def start(self, config: EndpointConfig, action: str) -> None:
        if self.busy:
            raise RuntimeError("a session is already active")
        if self.bundle is None:
            raise KeyBundleError("Load or create a key bundle first.")
        errors = config.validate(action)
        if errors:
            raise ValueError("; ".join(errors.values()))
        self.config = config
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, args=(config, action), name="sv-endpoint-worker", daemon=True)
        self._worker.start()

    def _run(self, cfg: EndpointConfig, action: str) -> None:
        role = Role(cfg.role)
        conn = None
        try:
            if action == "listen":
                with Listener(cfg.bind_host, cfg.bind_port) as lst:
                    self.listen_address = lst.address
                    self._set_state(SessionState.LISTENING, f"on {lst.address[0]}:{lst.port}")
                    while conn is None and not self._stop.is_set():
                        conn = lst.accept(timeout=0.5, stop_event=self._stop)
            else:
                self._set_state(SessionState.CONNECTING, f"to {cfg.remote_host}:{cfg.remote_port}")
                conn = connect(cfg.remote_host, cfg.remote_port, timeout=5, retries=2, backoff=(1.0, 2.0), stop_event=self._stop)
        except NetError as exc:
            self._set_state(SessionState.FAILED, explain_failure(exc))
            return
        if conn is None:
            self._set_state(SessionState.IDLE, "cancelled")
            return
        ch = MessageChannel(conn, role, secure=True).start()
        self.channel = ch
        self._set_state(SessionState.HANDSHAKING, f"peer {conn.peer_address[0]}:{conn.peer_address[1]}")
        try:
            ctx = SecureHandshake(self.bundle, cfg.rate, cfg.channels, cfg.chunk_ms, timeout=6).perform(ch)
        except (HandshakeError, NetError) as exc:
            msg = explain_failure(exc, ch)
            ch.close("handshake failed")
            self._alert("danger", msg)
            self._set_state(SessionState.FAILED, msg)
            return
        self.session_id = ctx.session_id.hex()
        self.session_started = time.monotonic()
        self._prev = {k: 0 for k in self._prev}
        self._set_state(SessionState.SECURE, f"peer {conn.peer_address[0]}:{conn.peer_address[1]}")
        self._monitor(ch)

    def _monitor(self, ch: MessageChannel) -> None:
        while not self._stop.is_set() and ch.conn.is_open:
            if self.link is None:  # no audio running: discard incoming audio so the peer is never blocked
                try:
                    while ch.receive(timeout=0) is not None:
                        pass
                except ChannelClosedError:
                    break
            self._check_alerts(ch)
            self._stop.wait(0.2)
        self._check_alerts(ch)
        user_stop = self._stop.is_set()
        self._teardown_audio(send_eos=user_stop)
        if user_stop:
            self._set_state(SessionState.CLOSING, "sending BYE")
            ch.close("user disconnected")
            self._set_state(SessionState.CLOSED, "you disconnected")
        else:
            reason = ch.close_reason
            ch.close()
            if ch.stats.bye_received:
                self._set_state(SessionState.CLOSED, f"peer disconnected ({ch.stats.bye_reason})")
            else:
                self._alert("danger", f"Link lost: {reason}")
                self._set_state(SessionState.FAILED, f"link lost: {reason}")
        self.session_started = None

    def _check_alerts(self, ch: MessageChannel) -> None:
        s = ch.stats
        voice_err = self.link.stats.decode_errors if self.link else self._prev["decode_errors"]
        now = {"auth_failures": s.auth_failures, "seq_rejects": s.seq_rejects, "seq_gaps": s.seq_gaps,
               "decode_errors": voice_err}
        d = {k: now[k] - self._prev[k] for k in now}
        if d["auth_failures"] > 0:
            self._alert("danger", f"{d['auth_failures']} frame(s) failed AES-GCM authentication and were dropped before decoding.")
        if d["seq_rejects"] > 0:
            self._alert("warning", f"{d['seq_rejects']} replayed or reordered frame(s) rejected.")
        if d["seq_gaps"] > 0:
            self._alert("warning", f"{d['seq_gaps']} frame(s) never delivered (dropped in transit, or rejected as shown above).")
        if d["decode_errors"] > 0:
            self._alert("danger", f"{d['decode_errors']} authenticated frame(s) failed classical decoding.")
        self._prev = now

    def disconnect(self) -> None:
        self._stop.set()

    def shutdown(self, timeout: float = 4.0) -> None:
        self.stop_metrics()
        self._stop.set()
        if self._worker is not None:
            self._worker.join(timeout)
        self._teardown_audio(send_eos=False)

    # ---------------------------------------------------------------- audio
    def start_audio(self, acfg: AudioConfig) -> None:
        with self._lock:
            if self.state is not SessionState.SECURE or self.channel is None:
                raise RuntimeError("Start audio after the secure session is established.")
            if self.link is not None:
                return
            cfg = self.config
            fmt = AudioFormat(cfg.rate, cfg.channels, cfg.chunk_ms)
            src = sink = None
            try:
                if acfg.input_kind == "mic":
                    src = MicrophoneSource(fmt, device=acfg.input_device)
                elif acfg.input_kind == "wav":
                    if not acfg.input_wav:
                        raise AudioError("Choose a WAV file for the input.")
                    src = WavFileSource(acfg.input_wav, fmt, realtime=True)
                else:
                    gen = {"speech": lambda: syn.speech_like(60), "tone": lambda: syn.sine_tone(440, 10, amplitude=0.3),
                           "chirp": lambda: syn.chirp(300, 3400, 10, amplitude=0.3)}[acfg.synth]
                    src = MemorySource(gen(), fmt, realtime=True, loop=True)
                if acfg.output_kind == "speaker":
                    sink = SpeakerSink(fmt, device=acfg.output_device)
                elif acfg.output_kind == "wav":
                    if not acfg.output_wav:
                        raise AudioError("Choose a WAV file for the output.")
                    sink = WavFileSink(acfg.output_wav, fmt, overwrite=True)
                else:
                    sink = NullSink(fmt)
                self.tx_levels.clear()
                self.rx_levels.clear()
                self._tap_src, self._tap_sink = TapSource(src, self.tx_levels), TapSink(sink, self.rx_levels)
                self._tap_src.muted, self._tap_sink.muted, self._tap_sink.gain = self._mic_muted, self._play_muted, self._volume
                self.link = VoiceLink(self.channel, codec_for_role(self.bundle, Role(cfg.role)), self._tap_src,
                                      self._tap_sink, send_policy="drop_oldest").start()
            except (AudioError, OSError, ValueError) as exc:
                for ep in (src, sink):
                    if ep is not None:
                        try:
                            ep.close()
                        except Exception:
                            pass
                self.link = None
                raise AudioError(str(exc)) from exc

    def stop_audio(self) -> None:
        self._teardown_audio(send_eos=True)

    def _teardown_audio(self, send_eos: bool) -> None:
        with self._lock:
            link, self.link = self.link, None
        if link is not None:
            link.close(send_eos=send_eos)

    def set_mic_muted(self, muted: bool) -> None:
        self._mic_muted = muted
        if self._tap_src:
            self._tap_src.muted = muted

    def set_playback_muted(self, muted: bool) -> None:
        self._play_muted = muted
        if self._tap_sink:
            self._tap_sink.muted = muted

    def set_volume(self, gain: float) -> None:
        self._volume = max(0.0, min(2.0, gain))
        if self._tap_sink:
            self._tap_sink.gain = self._volume

    # ------------------------------------------------------------- snapshot
    def snapshot(self) -> dict:
        ch, link = self.channel, self.link
        snap = {"state": self.state.value, "detail": self.detail, "session_id": self.session_id,
                "fingerprint": self.bundle.fingerprint if self.bundle else None, "build": version_string(),
                "bundle_path": self.bundle_path, "audio_running": link is not None,
                "elapsed": (time.monotonic() - self.session_started) if self.session_started else None,
                "listen_address": self.listen_address,
                "tx_levels": list(self.tx_levels), "rx_levels": list(self.rx_levels)}
        if ch is not None:
            snap["conn"] = asdict(ch.conn.stats) | {"status": ch.conn.status.value, "reason": ch.conn.close_reason}
            snap["channel"] = asdict(ch.stats) | {"protected": ch.protected, "confirmed": ch.confirmed}
        if link is not None:
            snap["voice"] = asdict(link.stats)
            inner_src = self._tap_src.inner if self._tap_src else None
            inner_sink = self._tap_sink.inner if self._tap_sink else None
            snap["mic"] = inner_src.stats.snapshot() if isinstance(inner_src, MicrophoneSource) else None
            snap["speaker"] = inner_sink.stats.snapshot() if isinstance(inner_sink, SpeakerSink) else None
        return snap

    # -------------------------------------------------------------- metrics
    METRIC_KEYS = ("state", "role", "audio_running", "frames_tx", "frames_rx", "bytes_tx", "bytes_rx", "send_dropped",
                   "auth_failures", "seq_gaps", "seq_rejects", "rtt_ms_avg", "rtt_ms_last", "chunks_tx", "chunks_rx",
                   "decode_errors", "encode_ms_avg", "decode_ms_avg", "speaker_underruns", "speaker_overruns",
                   "mic_overruns")

    def metrics_row(self) -> dict:
        """Counters for the per-second metrics CSV (Phase 8). Same keys every call; no secrets."""
        row = dict.fromkeys(self.METRIC_KEYS)
        ch, link = self.channel, self.link
        row.update(state=self.state.value, role=self.config.role if self.config else None, audio_running=link is not None)
        if ch is not None:
            c, s = ch.conn.stats, ch.stats
            row.update(frames_tx=c.frames_sent, frames_rx=c.frames_received, bytes_tx=c.bytes_sent,
                       bytes_rx=c.bytes_received, send_dropped=c.send_dropped, auth_failures=s.auth_failures,
                       seq_gaps=s.seq_gaps, seq_rejects=s.seq_rejects, rtt_ms_avg=s.avg_rtt_ms, rtt_ms_last=s.last_rtt_ms)
        if link is not None:
            v = link.stats
            row.update(chunks_tx=v.chunks_sent, chunks_rx=v.chunks_received, decode_errors=v.decode_errors,
                       encode_ms_avg=round(v.encode_ms_avg, 4), decode_ms_avg=round(v.decode_ms_avg, 4))
            inner_src = self._tap_src.inner if self._tap_src else None
            inner_sink = self._tap_sink.inner if self._tap_sink else None
            if isinstance(inner_sink, SpeakerSink):
                row.update(speaker_underruns=inner_sink.stats.underruns, speaker_overruns=inner_sink.stats.overruns)
            if isinstance(inner_src, MicrophoneSource):
                row["mic_overruns"] = inner_src.stats.overruns
        return row

    def start_metrics(self, path: str) -> None:
        self.stop_metrics()
        self._metrics = MetricsRecorder(path, self.metrics_row, label="endpoint").start()
        self.log.info("recording metrics to %s", path)

    def stop_metrics(self) -> None:
        rec, self._metrics = getattr(self, "_metrics", None), None
        if rec is not None:
            rec.stop()

    @property
    def metrics_active(self) -> bool:
        return getattr(self, "_metrics", None) is not None


def relay_metrics_row(relay: Optional[LabRelay]) -> dict:
    """Per-second relay counters (relay-visible data only: frame counts and sizes, never content)."""
    return relay.metrics_row() if relay is not None else dict.fromkeys(LabRelay.METRIC_KEYS)


class RelayController:
    """Keyless lab relay for the GUI. Holds no endpoint keys; exposes only relay-visible data."""

    def __init__(self, on_event: Callback = None) -> None:
        self._on_event = on_event or (lambda ev: None)
        self.relay: Optional[LabRelay] = None

    @property
    def running(self) -> bool:
        return self.relay is not None

    def start(self, config: RelayConfig) -> None:
        if self.relay is not None:
            raise RuntimeError("relay already running")
        self.relay = LabRelay(config, on_event=self._on_event).start()

    def arm(self, spec: Optional[AttackSpec]) -> None:
        if self.relay is None:
            raise RuntimeError("start the relay first")
        self.relay.set_policy(spec)

    def stop(self) -> None:
        self.stop_metrics()
        relay, self.relay = self.relay, None
        if relay is not None:
            relay.stop()

    def start_metrics(self, path: str) -> None:
        self.stop_metrics()
        self._metrics = MetricsRecorder(path, lambda: relay_metrics_row(self.relay), label="relay").start()

    def stop_metrics(self) -> None:
        rec, self._metrics = getattr(self, "_metrics", None), None
        if rec is not None:
            rec.stop()

    @property
    def metrics_active(self) -> bool:
        return getattr(self, "_metrics", None) is not None

    def snapshot(self) -> Optional[dict]:
        if self.relay is None:
            return None
        snap = self.relay.snapshot()
        snap["records"] = [asdict(r) for r in self.relay.observer.records(200)]
        return snap

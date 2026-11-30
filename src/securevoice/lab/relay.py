"""LabRelay: an explicit, application-owned MITM SIMULATION between SecureVoice endpoints.

    Source --TCP--> LabRelay (listen_host:listen_port) --TCP--> Destination (dest_host:dest_port)

Scope controls (enforced here):
  - Both addresses are explicit IPv4 literals; no scanning, discovery, ARP/DNS tricks
    or packet capture. The Source must be deliberately configured to connect here.
  - listen_host must be loopback/private/link-local and not 0.0.0.0; dest_host must be
    loopback/private/link-local. Public addresses are refused.
  - The first frame from a client must be a valid SecureVoice HELLO; otherwise the
    client is disconnected and the Destination is never contacted.
  - The relay holds NO keys: it imports nothing from securevoice.crypto and only sees
    headers, public handshake fields and AES-GCM ciphertext.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from ..net.connection import Connection
from ..net.endpoints import Listener, connect, validate_port
from ..net.errors import ConnectionClosedError, NetError
from ..protocol.header import HEADER_SIZE, VERSION, FrameHeader, HeaderError, MsgType
from .attacks import AttackPolicy, AttackSpec
from .observer import Observer

log = logging.getLogger("securevoice.lab")
BANNER = "LAB RELAY - application-owned MITM simulation for SecureVoice only. No keys; headers and ciphertext only."


class RelayScopeError(ValueError):
    pass


def _lab_ip(host: str, what: str, allow_any: bool = False) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise RelayScopeError(f"{what} must be an explicit IPv4 address, got {host!r}") from exc
    if ip.version != 4:
        raise RelayScopeError(f"{what} must be IPv4")
    if ip.is_unspecified and not allow_any:
        raise RelayScopeError(f"{what} 0.0.0.0 is not allowed: bind to the selected lab interface")
    if not (ip.is_loopback or ip.is_private or ip.is_link_local):
        raise RelayScopeError(f"{what} {ip} is not a loopback/private/link-local lab address")
    return host


@dataclass(frozen=True)
class RelayConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 50021
    dest_host: str = "127.0.0.1"
    dest_port: int = 50020
    hello_timeout: float = 10.0
    capture_dir: Optional[str] = None

    def __post_init__(self) -> None:
        _lab_ip(self.listen_host, "listen address")
        _lab_ip(self.dest_host, "destination address")
        validate_port(self.listen_port, allow_zero=True)
        validate_port(self.dest_port)


class LabRelay:
    def __init__(self, config: RelayConfig, policy: Optional[AttackPolicy] = None,
                 on_event: Optional[Callable[[dict], None]] = None) -> None:
        self.config = config
        self._policy = policy
        self._on_event = on_event or (lambda e: None)
        self.observer = Observer(capture_dir=config.capture_dir)
        self.events: list[dict] = []
        self._events_lock = threading.Lock()
        self._stop = threading.Event()
        self._listener: Optional[Listener] = None
        self._src: Optional[Connection] = None
        self._dst: Optional[Connection] = None
        self._threads: list[threading.Thread] = []
        self.state = "stopped"
        self.source_peer: Optional[tuple] = None
        self.sessions = 0
        self.sessions_ended = 0
        self.rejected_clients = 0

    # ---------------------------------------------------------------- control
    @property
    def listen_port(self) -> int:
        return self._listener.port if self._listener else self.config.listen_port

    def start(self) -> "LabRelay":
        self._listener = Listener(self.config.listen_host, self.config.listen_port)
        self.state = "listening"
        self._event("relay", f"{BANNER} Listening on {self.config.listen_host}:{self.listen_port}; "
                             f"destination {self.config.dest_host}:{self.config.dest_port}")
        t = threading.Thread(target=self._serve, name="sv-relay-serve", daemon=True)
        t.start()
        self._threads.append(t)
        return self

    def set_policy(self, spec: Optional[AttackSpec]) -> None:
        if spec is None:
            self._policy = None
            self._event("scenario", "disarmed (passthrough)")
        else:
            self._policy = AttackPolicy(spec, on_event=lambda kind, detail: self._event(kind, detail))
            self._event("scenario", f"armed {spec.describe()}")

    def stop(self) -> None:
        self._stop.set()
        for c in (self._src, self._dst):
            if c is not None:
                c.close(graceful=False)
        if self._listener:
            self._listener.close()
        for t in self._threads:
            if t is not threading.current_thread():
                t.join(timeout=3)
        self.observer.close()
        self.state = "stopped"
        self._event("relay", "stopped")

    def snapshot(self) -> dict:
        def link(c: Optional[Connection]):
            if c is None:
                return {"status": "not connected"}
            return {"status": c.status.value, "reason": c.close_reason, "peer": list(c.peer_address)}
        with self._events_lock:
            events = list(self.events[-200:])
        return {"state": self.state, "source_peer": self.source_peer, "listen": [self.config.listen_host, self.listen_port],
                "destination": [self.config.dest_host, self.config.dest_port], "source_link": link(self._src),
                "destination_link": link(self._dst), "sessions": self.sessions, "rejected_clients": self.rejected_clients,
                "scenario": self._policy.spec.scenario if self._policy else "AC-0 (passthrough)",
                "observer": self.observer.snapshot(), "events": events}

    METRIC_KEYS = ("state", "sessions", "rejected_clients", "frames_s2d", "frames_d2s", "bytes_s2d", "bytes_d2s",
                   "bitrate_s2d_bps", "bitrate_d2s_bps", "audio_frames", "events")

    def metrics_row(self) -> dict:
        """Per-second relay counters for the metrics CSV: relay-visible data only (counts and sizes)."""
        obs = self.observer.snapshot()
        fr, by, br = obs.get("frames") or {}, obs.get("bytes") or {}, obs.get("bitrate_bps") or {}
        return {"state": self.state, "sessions": self.sessions, "rejected_clients": self.rejected_clients,
                "frames_s2d": fr.get("S2D", 0), "frames_d2s": fr.get("D2S", 0), "bytes_s2d": by.get("S2D", 0),
                "bytes_d2s": by.get("D2S", 0), "bitrate_s2d_bps": br.get("S2D", 0), "bitrate_d2s_bps": br.get("D2S", 0),
                "audio_frames": (obs.get("by_type") or {}).get("AUDIO", 0), "events": len(self.events)}

    # -------------------------------------------------------------- internals
    def _event(self, kind: str, detail: str) -> None:
        ev = {"t_wall": time.time(), "kind": kind, "detail": detail}
        with self._events_lock:
            self.events.append(ev)
        log.info("relay %s: %s", kind, detail)
        try:
            self._on_event(ev)
        except Exception:
            log.exception("relay event callback failed")

    def _serve(self) -> None:
        while not self._stop.is_set():
            src = self._listener.accept(timeout=0.5, idle_timeout=None)
            if src is None:
                continue
            first = self._first_hello(src)
            if first is None:
                continue
            self.source_peer = src.peer_address
            try:
                dst = connect(self.config.dest_host, self.config.dest_port, timeout=5, idle_timeout=None)
            except NetError as exc:
                self._event("link", f"could not reach destination: {exc}")
                src.close(graceful=False)
                continue
            self._src, self._dst = src, dst
            self.sessions += 1
            self.state = "linked"
            self._event("link", f"source {src.peer_address[0]}:{src.peer_address[1]} <-> destination "
                                f"{self.config.dest_host}:{self.config.dest_port} linked (session #{self.sessions})")
            self._forward("S2D", first, dst)
            pumps = [threading.Thread(target=self._pump, args=("S2D", src, dst), name="sv-relay-s2d", daemon=True),
                     threading.Thread(target=self._pump, args=("D2S", dst, src), name="sv-relay-d2s", daemon=True)]
            for t in pumps:
                t.start()
            for t in pumps:
                t.join()
            for c in (src, dst):
                c.close(graceful=True, linger=1.0)
            self._event("link", f"session #{self.sessions} ended: source={src.close_reason!r} destination={dst.close_reason!r}")
            self._src = self._dst = None
            self.sessions_ended += 1
            self.state = "listening" if not self._stop.is_set() else "stopped"

    def _first_hello(self, src: Connection) -> Optional[bytes]:
        try:
            frame = src.recv(timeout=self.config.hello_timeout)
            h = FrameHeader.unpack(frame[:HEADER_SIZE]) if frame else None
        except (ConnectionClosedError, HeaderError):
            frame, h = None, None
        if frame is None or h is None or h.msg_type is not MsgType.HELLO or h.version != VERSION:
            self.rejected_clients += 1
            self._event("scope", f"rejected client {src.peer_address[0]}:{src.peer_address[1]}: "
                                 "first frame is not a SecureVoice HELLO (destination not contacted)")
            src.close(graceful=False)
            return None
        return frame

    def _pump(self, direction: str, a: Connection, b: Connection) -> None:
        while not self._stop.is_set():
            try:
                frame = a.recv(timeout=0.2)
            except ConnectionClosedError:
                break
            if frame is None:
                if not b.is_open:
                    break
                continue
            if not self._forward(direction, frame, b):
                break
        for c in (a, b):  # one side gone: close the other so both endpoints see the disruption
            if c.is_open:
                c.close(graceful=True, linger=1.0)

    def _forward(self, direction: str, frame: bytes, out: Connection) -> bool:
        actions = self._policy.on_frame(direction, frame) if self._policy else [("send", frame)]
        if not actions:
            self.observer.record(direction, frame, action="dropped")
        try:
            for kind, *arg in actions:
                if kind == "send":
                    self.observer.record(direction, arg[0], action="forwarded" if arg[0] is frame else "modified/injected")
                    out.send(arg[0], policy="block", timeout=5)
                elif kind == "sleep":
                    time.sleep(arg[0])
                elif kind == "raw":
                    out.inject_raw(arg[0])
                elif kind == "close":
                    self._event("link", arg[0])
                    for c in (self._src, self._dst):
                        if c is not None:
                            c.abort(arg[0])
                    return False
        except (NetError, ValueError) as exc:
            self._event("link", f"forwarding {direction} failed: {exc}")
            return False
        return True

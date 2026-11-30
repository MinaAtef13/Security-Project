"""Endpoint screen (Source or Destination): connection, key bundle, encryption status, audio, metrics, alerts, log."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSlider,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ..app.controller import AudioConfig, EndpointConfig, EndpointController, SessionState
from ..app.netinfo import local_ipv4_addresses, probe_tcp
from ..audio import AudioError, list_devices
from ..crypto.keys import KeyBundleError
from .theme import SPACE, mono_font
from .widgets import (
    AlertList,
    Banner,
    Card,
    GuiLogHandler,
    LogEmitter,
    LogView,
    MetricTile,
    PipelineView,
    StatusPill,
    WaveformView,
    drawn_icon,
    std_icon,
)

STATE_KIND = {SessionState.IDLE: "neutral", SessionState.LISTENING: "accent", SessionState.CONNECTING: "accent",
              SessionState.HANDSHAKING: "warn", SessionState.SECURE: "ok", SessionState.CLOSING: "warn",
              SessionState.CLOSED: "neutral", SessionState.FAILED: "danger"}
DEFAULTS = {"destination": (50020, "127.0.0.1", 50021), "source": (50022, "127.0.0.1", 50020)}


def default_key_dir() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SecureVoice" / "keys"
    base.mkdir(parents=True, exist_ok=True)
    return base


def fixtures_dir() -> str:
    p = Path(__file__).resolve().parents[3] / "recordings" / "fixtures"
    return str(p if p.exists() else Path.home())


class EndpointBridge(QObject):
    state = Signal(object, str)
    alert = Signal(str, str)
    probe = Signal(bool, str)


def _label(text: str, name: str = "") -> QLabel:
    lab = QLabel(text)
    if name:
        lab.setObjectName(name)
    return lab


class EndpointPage(QWidget):
    change_role = Signal()

    def __init__(self, role: str, lan: bool = False) -> None:
        super().__init__()
        if role not in ("source", "destination"):
            raise ValueError("role must be source or destination")
        self.role = role
        self.bridge = EndpointBridge()
        self._log_name = f"securevoice.endpoint.{role}.{id(self):x}"
        self.ctrl = EndpointController(on_state=self.bridge.state.emit, on_alert=self.bridge.alert.emit,
                                       log_name=self._log_name)
        self._last_tx = (time.monotonic(), 0)
        self._bitrate = 0.0
        self._build()
        self.bridge.state.connect(self._on_state)
        self.bridge.alert.connect(self.alerts.add_alert)
        self.bridge.probe.connect(self._on_probe)
        self._log_emitter = LogEmitter()
        self._log_emitter.line.connect(self.log.append_line)
        self._log_handler = GuiLogHandler(self._log_emitter)
        # This endpoint's log shows only this endpoint's own evidence (its controller logger), never another
        # endpoint's or the lab relay's records, even when several roles share one process (localhost demo).
        self._log_handler.addFilter(lambda rec: rec.name == self._log_name)
        logger = logging.getLogger("securevoice")
        logger.setLevel(logging.INFO)
        logger.addHandler(self._log_handler)
        self.combo_mode.setCurrentIndex(1 if lan else 0)
        self._apply_mode()
        self.timer = QTimer(self)
        self.timer.setInterval(200)
        self.timer.timeout.connect(self.refresh)
        self.timer.start()
        self.refresh()

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(2 * SPACE, 2 * SPACE, 2 * SPACE, SPACE)
        outer.setSpacing(SPACE)
        top = QHBoxLayout()
        title = _label("SecureVoice", "pageTitle")
        icon = QLabel()
        icon.setPixmap(drawn_icon("shield", size=22).pixmap(22, 22))
        top.addWidget(icon)
        top.addWidget(title)
        self.role_pill = StatusPill(self.role.title(), "accent")
        self.mode_pill = StatusPill("Localhost", "neutral")
        top.addWidget(self.role_pill)
        top.addWidget(self.mode_pill)
        top.addStretch(1)
        self.status_pill = StatusPill("Idle", "neutral")
        self.timer_label = _label("", "caption")
        top.addWidget(self.status_pill)
        top.addWidget(self.timer_label)
        self.btn_back = QPushButton("Change role")
        self.btn_back.clicked.connect(self._back)
        top.addWidget(self.btn_back)
        outer.addLayout(top)
        self.banner = Banner()
        outer.addWidget(self.banner)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        content = QWidget()
        grid = QGridLayout(content)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(SPACE + 4)
        grid.addWidget(self._connection_card(), 0, 0)
        grid.addWidget(self._key_card(), 0, 1)
        grid.addWidget(self._encryption_card(), 1, 0, 1, 2)
        grid.addWidget(self._audio_card(), 2, 0, 1, 2)
        grid.addWidget(self._metrics_card(), 3, 0, 1, 2)
        grid.addWidget(self._alerts_card(), 4, 0)
        grid.addWidget(self._log_card(), 4, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)
        self.scroll = scroll

    def _connection_card(self) -> Card:
        card = Card("Connection")
        g = QGridLayout()
        g.setHorizontalSpacing(SPACE)
        self.combo_mode = QComboBox()
        self.combo_mode.addItems(["Localhost (safe default)", "LAN lab"])
        self.combo_mode.currentIndexChanged.connect(self._apply_mode)
        bind_port, rhost, rport = DEFAULTS[self.role]
        self.combo_bind = QComboBox()
        self.combo_bind.setEditable(True)
        self.spin_bind = QSpinBox()
        self.spin_bind.setRange(0, 65535)
        self.spin_bind.setValue(bind_port)
        self.spin_bind.setToolTip("0 = any free port")
        self.edit_remote = QLineEdit(rhost)
        self.spin_remote = QSpinBox()
        self.spin_remote.setRange(1, 65535)
        self.spin_remote.setValue(rport)
        self.err_bind, self.err_remote = _label("", "fieldError"), _label("", "fieldError")
        g.addWidget(QLabel("Mode"), 0, 0)
        g.addWidget(self.combo_mode, 0, 1, 1, 2)
        g.addWidget(QLabel("Listen on"), 1, 0)
        g.addWidget(self.combo_bind, 1, 1)
        g.addWidget(self.spin_bind, 1, 2)
        g.addWidget(self.err_bind, 2, 1, 1, 2)
        g.addWidget(QLabel("Connect to"), 3, 0)
        g.addWidget(self.edit_remote, 3, 1)
        g.addWidget(self.spin_remote, 3, 2)
        g.addWidget(self.err_remote, 4, 1, 1, 2)
        g.setColumnStretch(1, 1)
        card.body.addLayout(g)
        row = QHBoxLayout()
        self.btn_listen = QPushButton("Listen")
        self.btn_connect = QPushButton("Connect")
        self.btn_disconnect = QPushButton("Disconnect")
        self.btn_probe = QPushButton("Test connection")
        self.btn_listen.clicked.connect(self.do_listen)
        self.btn_connect.clicked.connect(self.do_connect)
        self.btn_disconnect.clicked.connect(self.do_disconnect)
        self.btn_probe.clicked.connect(self.do_probe)
        for b in (self.btn_listen, self.btn_connect, self.btn_disconnect, self.btn_probe):
            row.addWidget(b)
        row.addStretch(1)
        card.body.addLayout(row)
        self.hint = _label("", "caption")
        self.hint.setWordWrap(True)
        card.body.addWidget(self.hint)
        fw = QHBoxLayout()
        self.fw_label = QLabel()
        self.fw_label.setFont(mono_font(8))
        self.fw_label.setWordWrap(True)
        self.fw_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.btn_copy_fw = QPushButton("Copy")
        self.btn_copy_fw.clicked.connect(lambda: QApplication.clipboard().setText(self._firewall_cmd()))
        fw.addWidget(self.fw_label, 1)
        fw.addWidget(self.btn_copy_fw)
        card.body.addLayout(fw)
        return card

    def _key_card(self) -> Card:
        card = Card("Key bundle (endpoints only)")
        self.key_file = QLabel("No key bundle loaded")
        self.key_fp = QLabel("")
        self.key_fp.setFont(mono_font(9))
        card.body.addWidget(self.key_file)
        card.body.addWidget(self.key_fp)
        row = QHBoxLayout()
        self.btn_load_key = QPushButton(std_icon("SP_DialogOpenButton"), "Load bundle…")
        self.btn_new_key = QPushButton("Create new…")
        self.btn_show_params = QPushButton("Show educational parameters")
        self.btn_show_params.setCheckable(True)
        self.btn_load_key.clicked.connect(self._choose_load_bundle)
        self.btn_new_key.clicked.connect(self._choose_create_bundle)
        self.btn_show_params.toggled.connect(self._toggle_params)
        for b in (self.btn_load_key, self.btn_new_key, self.btn_show_params):
            row.addWidget(b)
        row.addStretch(1)
        card.body.addLayout(row)
        self.params_label = QLabel("")
        self.params_label.setFont(mono_font(8))
        self.params_label.setWordWrap(True)
        self.params_label.hide()
        card.body.addWidget(self.params_label)
        note = _label("Copy the bundle by USB to the other endpoint only, never to the relay laptop. "
                      "Read the fingerprints aloud to confirm both match. The AES key itself is never shown.", "caption")
        note.setWordWrap(True)
        card.body.addWidget(note)
        card.body.addStretch(1)
        return card

    def _encryption_card(self) -> Card:
        card = Card("Encryption")
        self.pipeline = PipelineView()
        card.body.addWidget(self.pipeline)
        row = QHBoxLayout()
        self.aes_icon = QLabel()
        self.aes_label = QLabel("AES-GCM authentication: no session")
        self.confirm_label = _label("Key confirmation: not started", "caption")
        self.session_label = _label("", "caption")
        row.addWidget(self.aes_icon)
        row.addWidget(self.aes_label)
        row.addSpacing(2 * SPACE)
        row.addWidget(self.confirm_label)
        row.addStretch(1)
        row.addWidget(self.session_label)
        card.body.addLayout(row)
        return card

    def _audio_card(self) -> Card:
        card = Card("Audio")
        g = QGridLayout()
        g.setHorizontalSpacing(SPACE)
        self.combo_in_kind = QComboBox()
        self.combo_in_kind.addItems(["Microphone", "WAV fixture", "Synthetic speech-like"])
        self.combo_in_dev = QComboBox()
        self.btn_in_file = QPushButton("Choose WAV…")
        self.lbl_in_file = _label("", "caption")
        self.combo_out_kind = QComboBox()
        self.combo_out_kind.addItems(["Speakers", "WAV file", "Discard"])
        self.combo_out_dev = QComboBox()
        self.btn_out_file = QPushButton("Choose WAV…")
        self.lbl_out_file = _label("", "caption")
        self._fill_devices()
        self.btn_in_file.clicked.connect(self._choose_in_wav)
        self.btn_out_file.clicked.connect(self._choose_out_wav)
        self.combo_in_kind.currentIndexChanged.connect(self._sync_audio_inputs)
        self.combo_out_kind.currentIndexChanged.connect(self._sync_audio_inputs)
        g.addWidget(QLabel("Input"), 0, 0)
        g.addWidget(self.combo_in_kind, 0, 1)
        g.addWidget(self.combo_in_dev, 0, 2)
        g.addWidget(self.btn_in_file, 0, 3)
        g.addWidget(self.lbl_in_file, 1, 1, 1, 3)
        g.addWidget(QLabel("Output"), 2, 0)
        g.addWidget(self.combo_out_kind, 2, 1)
        g.addWidget(self.combo_out_dev, 2, 2)
        g.addWidget(self.btn_out_file, 2, 3)
        g.addWidget(self.lbl_out_file, 3, 1, 1, 3)
        g.setColumnStretch(2, 1)
        card.body.addLayout(g)
        row = QHBoxLayout()
        self.btn_audio = QPushButton("Start audio")
        self.btn_audio.setObjectName("primary")
        self.btn_audio.clicked.connect(self._toggle_audio)
        self.btn_mute_mic = QPushButton(drawn_icon("mic"), "Mute mic")
        self.btn_mute_mic.setCheckable(True)
        self.btn_mute_mic.toggled.connect(self._mute_mic)
        self.btn_mute_play = QPushButton(std_icon("SP_MediaVolume"), "Mute playback")
        self.btn_mute_play.setCheckable(True)
        self.btn_mute_play.toggled.connect(self._mute_play)
        self.slider_vol = QSlider(Qt.Orientation.Horizontal)
        self.slider_vol.setRange(0, 150)
        self.slider_vol.setValue(100)
        self.slider_vol.setFixedWidth(140)
        self.slider_vol.setAccessibleName("Playback volume")
        self.vol_label = _label("100%", "caption")
        self.slider_vol.valueChanged.connect(self._volume)
        for w in (self.btn_audio, self.btn_mute_mic, self.btn_mute_play, QLabel("Volume"), self.slider_vol, self.vol_label):
            row.addWidget(w)
        row.addStretch(1)
        card.body.addLayout(row)
        self.wave_tx = WaveformView("Outgoing", "wave_tx")
        self.wave_rx = WaveformView("Incoming", "wave_rx")
        card.body.addWidget(self.wave_tx)
        card.body.addWidget(self.wave_rx)
        self._sync_audio_inputs()
        return card

    def _metrics_card(self) -> Card:
        card = Card("Performance and security counters")
        g = QGridLayout()
        g.setSpacing(SPACE)
        specs = [("rtt", "Round-trip time", "Encrypted PING/PONG"), ("frames", "Frames tx / rx", ""),
                 ("bitrate", "Bitrate tx", "On the wire, including encryption overhead"),
                 ("auth", "Auth failures", "Frames that failed AES-GCM verification (dropped before decoding)"),
                 ("replay", "Replays rejected", "Frames with an old sequence number"),
                 ("gaps", "Seq gaps", "Frames that never arrived"),
                 ("underruns", "Playback underruns", "Speaker ran out of audio (silence played)"),
                 ("overruns", "Mic overruns", "Captured audio dropped because the queue was full"),
                 ("codec", "Classical enc / dec", "Affine + Playfair + encoding time per frame"),
                 ("latency", "Latency", "Header send time to receipt; only meaningful on one machine (localhost)")]
        self.tiles: dict[str, MetricTile] = {}
        for i, (key, cap, tip) in enumerate(specs):
            tile = MetricTile(cap, tip)
            self.tiles[key] = tile
            g.addWidget(tile, i // 5, i % 5)
        card.body.addLayout(g)
        return card

    def _alerts_card(self) -> Card:
        card = Card("Alerts")
        self.alerts = AlertList()
        card.body.addWidget(self.alerts)
        return card

    def _log_card(self) -> Card:
        card = Card("Log (sanitized, no keys or audio)")
        self.log = LogView()
        card.body.addWidget(self.log)
        row = QHBoxLayout()
        b1, b2 = QPushButton("Export log…"), QPushButton("Export evidence…")
        b1.clicked.connect(self._export_log)
        b2.clicked.connect(self._export_evidence)
        self.btn_metrics = QPushButton("Record metrics…")
        self.btn_metrics.setCheckable(True)
        self.btn_metrics.setToolTip("Write one CSV row per second: CPU, memory, frames, gaps, underruns, "
                                    "auth failures, RTT (no audio, no keys)")
        self.btn_metrics.toggled.connect(self._toggle_metrics)
        row.addWidget(b1)
        row.addWidget(b2)
        row.addWidget(self.btn_metrics)
        row.addStretch(1)
        card.body.addLayout(row)
        return card

    # -------------------------------------------------------------- behaviour
    def _apply_mode(self) -> None:
        lan = self.combo_mode.currentIndex() == 1
        self.combo_bind.clear()
        if lan:
            addrs = local_ipv4_addresses()
            for ip, kind in addrs:
                self.combo_bind.addItem(f"{ip}", ip)
                self.combo_bind.setItemData(self.combo_bind.count() - 1, kind, Qt.ItemDataRole.ToolTipRole)
            if not addrs:
                self.combo_bind.addItem("")
            if self.edit_remote.text() == "127.0.0.1":
                self.edit_remote.setText("")
            self.edit_remote.setPlaceholderText("Peer IP, for example 192.168.1.20")
            self.mode_pill.set("LAN lab", "warn")
            self.hint.setText("LAN lab: pick this laptop's lab interface. The listener needs an inbound firewall rule "
                              "(run the command below once in an administrator PowerShell). Use Test connection first.")
        else:
            self.combo_bind.addItem("127.0.0.1", "127.0.0.1")
            if not self.edit_remote.text():
                self.edit_remote.setText("127.0.0.1")
            self.mode_pill.set("Localhost", "neutral")
            self.hint.setText("Localhost: start the Destination first (Listen on 50020). For a relay test start the Lab "
                              "relay next (listens on 50021), then the Source (Connect to 50021, or 50020 for a direct call).")
        if self.ctrl.link is None:
            # Localhost: both endpoints usually share one laptop -> safe synthetic input, no speaker (no feedback).
            # LAN: a real call on separate laptops -> microphone and speakers.
            self.combo_in_kind.setCurrentIndex(0 if lan else 2)
            self.combo_out_kind.setCurrentIndex(0 if lan else 2)
        self.combo_bind.setEditable(lan)
        self.fw_label.setVisible(lan)
        self.btn_copy_fw.setVisible(lan)
        self.btn_probe.setVisible(lan)
        self.fw_label.setText(self._firewall_cmd())

    def _firewall_cmd(self) -> str:
        port = self.spin_bind.value()
        return (f'New-NetFirewallRule -DisplayName "SecureVoice {port}" -Direction Inbound -Protocol TCP '
                f'-LocalPort {port} -Profile Private -Action Allow')

    def _config(self) -> EndpointConfig:
        return EndpointConfig(role=self.role, lan=self.combo_mode.currentIndex() == 1,
                              bind_host=self.combo_bind.currentText().strip(), bind_port=self.spin_bind.value(),
                              remote_host=self.edit_remote.text().strip(), remote_port=self.spin_remote.value())

    def _start(self, action: str) -> None:
        self.err_bind.setText("")
        self.err_remote.setText("")
        cfg = self._config()
        errors = cfg.validate(action)
        if errors:
            self.err_bind.setText(" ".join(v for k, v in errors.items() if k.startswith("bind")))
            self.err_remote.setText(" ".join(v for k, v in errors.items() if k.startswith("remote")))
            return
        try:
            self.ctrl.start(cfg, action)
        except KeyBundleError as exc:
            self.banner.show_message(str(exc), "warn")
        except (RuntimeError, ValueError) as exc:
            self.banner.show_message(str(exc), "danger")

    def do_listen(self) -> None:
        self._start("listen")

    def do_connect(self) -> None:
        self._start("connect")

    def do_disconnect(self) -> None:
        self.ctrl.disconnect()

    def do_probe(self) -> None:
        host, port = self.edit_remote.text().strip(), self.spin_remote.value()
        self.btn_probe.setEnabled(False)
        threading.Thread(target=lambda: self.bridge.probe.emit(*probe_tcp(host, port)), daemon=True).start()

    def _on_probe(self, ok: bool, text: str) -> None:
        self.btn_probe.setEnabled(True)
        self.banner.show_message(text, "ok" if ok else "warn")

    def load_bundle_path(self, path: str) -> bool:
        try:
            fp = self.ctrl.load_bundle(path)
        except (KeyBundleError, OSError) as exc:
            self.banner.show_message(f"Couldn't load the key bundle: {exc}", "danger")
            return False
        self._show_bundle(path, fp, "loaded")
        return True

    def create_bundle_path(self, path: str) -> bool:
        try:
            fp = self.ctrl.create_bundle(path, overwrite=True)
        except (KeyBundleError, OSError) as exc:
            self.banner.show_message(f"Couldn't create the key bundle: {exc}", "danger")
            return False
        self._show_bundle(path, fp, "created")
        self.banner.show_message(f"Key bundle created. Copy {Path(path).name} by USB to the other endpoint only, "
                                 f"load it there, and confirm the fingerprint {fp} matches.", "info")
        return True

    def _show_bundle(self, path: str, fp: str, verb: str) -> None:
        self.key_file.setText(f"{Path(path).name}  ·  valid, {verb}")
        self.key_fp.setText(f"Fingerprint {fp}")
        self.btn_show_params.setChecked(False)

    def _choose_load_bundle(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load key bundle", str(default_key_dir()), "SecureVoice key bundle (*.svkey)")
        if path:
            self.load_bundle_path(path)

    def _choose_create_bundle(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Create key bundle", str(default_key_dir() / "lab.svkey"),
                                              "SecureVoice key bundle (*.svkey)")
        if path:
            self.create_bundle_path(path)

    def _toggle_params(self, on: bool) -> None:
        lines = self.ctrl.educational_parameters() if on else []
        if on and not lines:
            self.btn_show_params.setChecked(False)
            self.banner.show_message("Load a key bundle first.", "warn")
            return
        self.params_label.setText("\n".join(lines))  # displayed only here, never logged
        self.params_label.setVisible(on)

    def _fill_devices(self) -> None:
        for combo, kind in ((self.combo_in_dev, "input"), (self.combo_out_dev, "output")):
            combo.clear()
            combo.addItem(f"Default {kind} device", None)
            try:
                for d in list_devices():
                    if (d.max_input_channels if kind == "input" else d.max_output_channels) > 0:
                        combo.addItem(f"{d.name} ({d.hostapi})", d.index)
            except AudioError as exc:
                combo.setToolTip(f"Audio devices unavailable: {exc}")

    def _sync_audio_inputs(self) -> None:
        in_kind, out_kind = self.combo_in_kind.currentIndex(), self.combo_out_kind.currentIndex()
        self.combo_in_dev.setVisible(in_kind == 0)
        self.btn_in_file.setVisible(in_kind == 1)
        self.lbl_in_file.setVisible(in_kind == 1)
        self.btn_mute_mic.setText("Mute mic" if in_kind == 0 else "Mute input")
        self.combo_out_dev.setVisible(out_kind == 0)
        self.btn_out_file.setVisible(out_kind == 1)
        self.lbl_out_file.setVisible(out_kind == 1)

    def set_input_wav(self, path: str) -> None:
        self.combo_in_kind.setCurrentIndex(1)
        self.lbl_in_file.setText(path)

    def set_output_wav(self, path: str) -> None:
        self.combo_out_kind.setCurrentIndex(1)
        self.lbl_out_file.setText(path)

    def _choose_in_wav(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Input WAV", fixtures_dir(), "WAV audio (*.wav)")
        if path:
            self.set_input_wav(path)

    def _choose_out_wav(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save received audio", str(Path(fixtures_dir()).parent / "received.wav"),
                                              "WAV audio (*.wav)")
        if path:
            self.set_output_wav(path)

    def _audio_config(self) -> AudioConfig:
        return AudioConfig(
            input_kind=("mic", "wav", "synth")[self.combo_in_kind.currentIndex()],
            input_device=self.combo_in_dev.currentData(), input_wav=self.lbl_in_file.text() or None, synth="speech",
            output_kind=("speaker", "wav", "none")[self.combo_out_kind.currentIndex()],
            output_device=self.combo_out_dev.currentData(), output_wav=self.lbl_out_file.text() or None)

    def start_audio(self) -> bool:
        try:
            self.ctrl.start_audio(self._audio_config())
        except (AudioError, RuntimeError) as exc:
            self.banner.show_message(f"Couldn't start audio: {exc}", "danger")
            return False
        return True

    def stop_audio(self) -> None:
        self.ctrl.stop_audio()

    def _toggle_audio(self) -> None:
        if self.ctrl.link is None:
            self.start_audio()
        else:
            self.stop_audio()
        self.refresh()

    def _mute_mic(self, on: bool) -> None:
        self.ctrl.set_mic_muted(on)
        self.btn_mute_mic.setIcon(drawn_icon("mic_off" if on else "mic"))

    def _mute_play(self, on: bool) -> None:
        self.ctrl.set_playback_muted(on)
        self.btn_mute_play.setIcon(std_icon("SP_MediaVolumeMuted" if on else "SP_MediaVolume"))

    def _volume(self, value: int) -> None:
        self.vol_label.setText(f"{value}%")
        self.ctrl.set_volume(value / 100)

    def _on_state(self, state: SessionState, detail: str) -> None:
        if state is SessionState.FAILED:
            self.banner.show_message(detail, "danger")
        elif state is SessionState.SECURE:
            self.banner.show_message(f"Secure session established ({detail}). AES-256-GCM keys confirmed; "
                                     "you can start audio.", "ok")
        elif state is SessionState.CLOSED:
            self.banner.show_message(f"Session closed: {detail}.", "info")
        elif state is SessionState.LISTENING:
            self.banner.show_message(f"Listening {detail}. Waiting for the peer to connect.", "info")
        self.refresh()

    def refresh(self) -> None:
        snap = self.ctrl.snapshot()
        state = self.ctrl.state
        label = state.value + (f" {snap['detail']}" if state in (SessionState.LISTENING, SessionState.CONNECTING) else "")
        self.status_pill.set(("Secure session" if state is SessionState.SECURE else label), STATE_KIND[state])
        el = snap.get("elapsed")
        self.timer_label.setText(time.strftime("%H:%M:%S", time.gmtime(el)) if el is not None else "")
        busy = self.ctrl.busy
        for b in (self.btn_listen, self.btn_connect, self.combo_mode, self.btn_back, self.btn_load_key, self.btn_new_key):
            b.setEnabled(not busy)
        self.btn_disconnect.setEnabled(busy)
        self.btn_disconnect.setText("Cancel" if state in (SessionState.LISTENING, SessionState.CONNECTING) else "Disconnect")
        secure = state is SessionState.SECURE
        self.btn_audio.setEnabled(secure)
        self.btn_audio.setText("Stop audio" if snap["audio_running"] else "Start audio")
        ch = snap.get("channel")
        confirmed = bool(ch and ch["confirmed"]) and secure
        self.pipeline.set_active(confirmed)
        if ch and ch["protected"]:
            n = ch["auth_failures"]
            self.aes_label.setText(f"AES-GCM authentication: verified · {n} failed frame{'s' if n != 1 else ''} dropped")
            self.aes_icon.setPixmap(drawn_icon("shield", "#27500a" if n == 0 else "#854f0b").pixmap(18, 18))
            self.confirm_label.setText("Key confirmation: passed" if ch["confirmed"] else "Key confirmation: in progress")
        else:
            self.aes_label.setText("AES-GCM authentication: no session")
            self.aes_icon.setPixmap(drawn_icon("lock", "#888780").pixmap(18, 18))
            self.confirm_label.setText("Key confirmation: failed" if state is SessionState.FAILED and "confirmation" in self.ctrl.detail
                                       else "Key confirmation: not started")
        self.session_label.setText(f"Session {snap['session_id']}" if snap.get("session_id") and secure else "")
        self._refresh_metrics(snap)
        self.wave_tx.set_levels(snap["tx_levels"])
        self.wave_rx.set_levels(snap["rx_levels"])

    def _refresh_metrics(self, snap: dict) -> None:
        conn, ch, voice = snap.get("conn"), snap.get("channel"), snap.get("voice")
        t = self.tiles
        if not conn:
            for tile in t.values():
                tile.set("—")
            return
        rtt = ch.get("avg_rtt_ms")
        t["rtt"].set(f"{rtt:.1f} ms" if rtt is not None else "—")
        t["frames"].set(f"{conn['frames_sent']:,} / {conn['frames_received']:,}")
        now = time.monotonic()
        dt = now - self._last_tx[0]
        if dt >= 1.0:
            self._bitrate = (conn["bytes_sent"] - self._last_tx[1]) * 8 / dt / 1000
            self._last_tx = (now, conn["bytes_sent"])
        t["bitrate"].set(f"{self._bitrate:,.0f} kbit/s")
        t["auth"].set(str(ch["auth_failures"]), "danger" if ch["auth_failures"] else None)
        t["replay"].set(str(ch["seq_rejects"]), "warn" if ch["seq_rejects"] else None)
        t["gaps"].set(str(ch["seq_gaps"]), "warn" if ch["seq_gaps"] else None)
        spk, mic = snap.get("speaker"), snap.get("mic")
        t["underruns"].set(str(spk["underruns"]) if spk else "n/a")
        t["overruns"].set(str(mic["overruns"]) if mic else "n/a")
        if voice:
            t["codec"].set(f"{voice['encode_ms_avg']:.2f} / {voice['decode_ms_avg']:.2f} ms")
            lat = voice.get("latency_ms_last")
            t["latency"].set(f"{lat:.0f} ms" if lat is not None and self.combo_mode.currentIndex() == 0 else "n/a")
        else:
            t["codec"].set("—")
            t["latency"].set("—")

    def _export_log(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export log", str(Path.home() / "securevoice_log.txt"), "Text (*.txt)")
        if path:
            Path(path).write_text(self.log.toPlainText(), encoding="utf-8")

    def evidence(self) -> dict:
        snap = self.ctrl.snapshot()
        snap.pop("tx_levels", None)
        snap.pop("rx_levels", None)
        snap["alerts"] = self.alerts.texts()
        snap["role"] = self.role
        snap["exported_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        return snap

    def record_metrics_path(self, path: Optional[str]) -> None:
        """Start (path) or stop (None) the per-second metrics CSV."""
        if path:
            self.ctrl.start_metrics(path)
            self.btn_metrics.setText("Stop metrics")
        else:
            self.ctrl.stop_metrics()
            self.btn_metrics.setText("Record metrics…")
        self.btn_metrics.blockSignals(True)
        self.btn_metrics.setChecked(bool(path))
        self.btn_metrics.blockSignals(False)

    def _toggle_metrics(self, on: bool) -> None:
        if not on:
            self.record_metrics_path(None)
            return
        path, _ = QFileDialog.getSaveFileName(self, "Record metrics CSV",
                                              str(Path.home() / f"metrics_{self.role}.csv"), "CSV (*.csv)")
        self.record_metrics_path(path or None)

    def _export_evidence(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export link evidence", str(Path.home() / f"link_health_{self.role}.json"),
                                              "JSON (*.json)")
        if path:
            Path(path).write_text(json.dumps(self.evidence(), indent=2, default=str), encoding="utf-8")

    def _back(self) -> None:
        if not self.ctrl.busy:
            self.change_role.emit()

    def shutdown(self) -> None:
        self.timer.stop()
        self.ctrl.shutdown()
        logging.getLogger("securevoice").removeHandler(self._log_handler)

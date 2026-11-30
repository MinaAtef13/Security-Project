"""Lab relay screen: keyless MITM simulation. Shows only what the relay itself can see or did."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..app.controller import RelayController
from ..app.netinfo import local_ipv4_addresses
from ..lab.attacks import SCENARIOS, AttackSpec
from ..lab.relay import RelayConfig, RelayScopeError
from ..net import NetError
from .theme import COLORS, SPACE, mono_font
from .widgets import Banner, Card, MetricTile, StatusPill, drawn_icon


class RelayBridge(QObject):
    event = Signal(dict)


def _caption(text: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName("caption")
    lab.setWordWrap(True)
    return lab


class RelayPage(QWidget):
    change_role = Signal()

    def __init__(self, lan: bool = False) -> None:
        super().__init__()
        self.bridge = RelayBridge()
        self.ctrl = RelayController(on_event=self.bridge.event.emit)
        self.bridge.event.connect(self._on_event)
        self._build()
        self.combo_mode.setCurrentIndex(1 if lan else 0)
        self._apply_mode()
        self.timer = QTimer(self)
        self.timer.setInterval(300)
        self.timer.timeout.connect(self.refresh)
        self.timer.start()
        self.refresh()

    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(2 * SPACE, 2 * SPACE, 2 * SPACE, SPACE)
        outer.setSpacing(SPACE)
        top = QHBoxLayout()
        icon = QLabel()
        icon.setPixmap(drawn_icon("relay", size=22).pixmap(22, 22))
        title = QLabel("SecureVoice")
        title.setObjectName("pageTitle")
        top.addWidget(icon)
        top.addWidget(title)
        top.addWidget(StatusPill("Lab relay", "warn"))
        self.mode_pill = StatusPill("Localhost", "neutral")
        top.addWidget(self.mode_pill)
        top.addStretch(1)
        self.status_pill = StatusPill("Stopped", "neutral")
        top.addWidget(self.status_pill)
        self.btn_back = QPushButton("Change role")
        self.btn_back.clicked.connect(lambda: (not self.ctrl.running) and self.change_role.emit())
        top.addWidget(self.btn_back)
        outer.addLayout(top)
        scope = Banner()
        scope.show_message("Lab MITM simulation for this project only. The relay holds no keys and never sees plaintext "
                           "or classical-layer output: only headers, public handshake fields and AES-GCM ciphertext. "
                           "Only SecureVoice clients deliberately pointed at this relay are forwarded.", "warn")
        outer.addWidget(scope)
        self.banner = Banner()
        outer.addWidget(self.banner)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        content = QWidget()
        grid = QGridLayout(content)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(SPACE + 4)
        grid.addWidget(self._config_card(), 0, 0)
        grid.addWidget(self._links_card(), 0, 1)
        grid.addWidget(self._counters_card(), 1, 0, 1, 2)
        grid.addWidget(self._table_card(), 2, 0, 1, 2)
        grid.addWidget(self._scenario_card(), 3, 0)
        grid.addWidget(self._events_card(), 3, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)
        self.scroll = scroll

    def _config_card(self) -> Card:
        card = Card("Relay configuration")
        g = QGridLayout()
        self.combo_mode = QComboBox()
        self.combo_mode.addItems(["Localhost (safe default)", "LAN lab"])
        self.combo_mode.currentIndexChanged.connect(self._apply_mode)
        self.combo_listen = QComboBox()
        self.spin_listen = QSpinBox()
        self.spin_listen.setRange(0, 65535)
        self.spin_listen.setValue(50021)
        self.edit_dest = QLineEdit("127.0.0.1")
        self.spin_dest = QSpinBox()
        self.spin_dest.setRange(1, 65535)
        self.spin_dest.setValue(50020)
        g.addWidget(QLabel("Mode"), 0, 0)
        g.addWidget(self.combo_mode, 0, 1, 1, 2)
        g.addWidget(QLabel("Listen for Source"), 1, 0)
        g.addWidget(self.combo_listen, 1, 1)
        g.addWidget(self.spin_listen, 1, 2)
        g.addWidget(QLabel("Destination"), 2, 0)
        g.addWidget(self.edit_dest, 2, 1)
        g.addWidget(self.spin_dest, 2, 2)
        g.setColumnStretch(1, 1)
        card.body.addLayout(g)
        row = QHBoxLayout()
        self.btn_start = QPushButton("Start relay")
        self.btn_start.setObjectName("primary")
        self.btn_stop = QPushButton("Stop relay")
        self.btn_start.clicked.connect(self.start_relay)
        self.btn_stop.clicked.connect(self.stop_relay)
        self.btn_metrics = QPushButton("Record metrics…")
        self.btn_metrics.setCheckable(True)
        self.btn_metrics.setToolTip("Write one CSV row per second: CPU, memory, frames and bitrate per direction")
        self.btn_metrics.toggled.connect(self._toggle_metrics)
        row.addWidget(self.btn_start)
        row.addWidget(self.btn_stop)
        row.addWidget(self.btn_metrics)
        row.addStretch(1)
        card.body.addLayout(row)
        card.body.addWidget(_caption("Start the Destination first. Point the Source at this relay's listen address. "
                                     "The relay connects to the Destination when the Source connects."))
        return card

    def _links_card(self) -> Card:
        card = Card("Application links")
        self.src_link = QLabel("Source link: not connected")
        self.dst_link = QLabel("Destination link: not connected")
        self.public_meta = _caption("")
        self.public_meta.setFont(mono_font(8))
        for w in (self.src_link, self.dst_link, self.public_meta):
            card.body.addWidget(w)
        card.body.addStretch(1)
        return card

    def _counters_card(self) -> Card:
        card = Card("Passive counters (relay view)")
        g = QGridLayout()
        g.setSpacing(SPACE)
        specs = [("s2d", "Frames S→D"), ("d2s", "Frames D→S"), ("size", "Typical frame size"), ("rate", "Rate S→D"),
                 ("entropy", "Ciphertext entropy"), ("chi", "Chi-square vs uniform")]
        self.tiles = {}
        for i, (k, cap) in enumerate(specs):
            tile = MetricTile(cap, "Entropy near 8 bit/byte does not by itself prove security" if k == "entropy" else "")
            self.tiles[k] = tile
            g.addWidget(tile, 0, i)
        card.body.addLayout(g)
        return card

    def _table_card(self) -> Card:
        card = Card("Passive view: latest frames (read-only)")
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Time", "Dir", "Type", "Seq", "Bytes", "Relay action", "Ciphertext preview (16 B)"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setFont(mono_font(8))
        # Fixed column widths: ResizeToContents re-measured the header on every setItem and could
        # spin in an endless relayout (found as a GUI freeze in Phase 6 screenshot runs).
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for col, width in enumerate((118, 48, 66, 66, 58, 130)):
            self.table.setColumnWidth(col, width)
        hdr.setStretchLastSection(True)
        vh = self.table.verticalHeader()
        vh.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        vh.setDefaultSectionSize(22)
        self.table.setMinimumHeight(220)
        self._table_sig = None
        card.body.addWidget(self.table)
        return card

    def _scenario_card(self) -> Card:
        card = Card("Fault scenarios (lab only)")
        self.combo_scn = QComboBox()
        for k, v in SCENARIOS.items():
            self.combo_scn.addItem(f"{k}  {v}", k)
        g = QGridLayout()
        self.combo_dir = QComboBox()
        self.combo_dir.addItems(["S2D", "D2S"])
        self.spin_frame, self.spin_count, self.spin_delay, self.spin_seed = QSpinBox(), QSpinBox(), QSpinBox(), QSpinBox()
        self.spin_frame.setRange(1, 1_000_000)
        self.spin_frame.setValue(100)
        self.spin_count.setRange(1, 1000)
        self.spin_count.setValue(3)
        self.spin_delay.setRange(0, 60_000)
        self.spin_delay.setValue(300)
        self.spin_delay.setSuffix(" ms")
        self.spin_seed.setRange(0, 2**31 - 1)
        self.spin_seed.setValue(401)
        for i, (lab, w) in enumerate([("Direction", self.combo_dir), ("From audio frame #", self.spin_frame),
                                      ("Count", self.spin_count), ("Delay", self.spin_delay), ("Seed", self.spin_seed)]):
            g.addWidget(QLabel(lab), i // 2, (i % 2) * 2)
            g.addWidget(w, i // 2, (i % 2) * 2 + 1)
        card.body.addWidget(self.combo_scn)
        card.body.addLayout(g)
        row = QHBoxLayout()
        self.btn_arm = QPushButton("Arm scenario")
        self.btn_disarm = QPushButton("Disarm")
        self.btn_arm.clicked.connect(self.arm)
        self.btn_disarm.clicked.connect(lambda: self.ctrl.running and self.ctrl.arm(None))
        row.addWidget(self.btn_arm)
        row.addWidget(self.btn_disarm)
        row.addStretch(1)
        card.body.addLayout(row)
        self.armed_label = _caption("Passthrough (AC-0)")
        card.body.addWidget(self.armed_label)
        return card

    def _events_card(self) -> Card:
        card = Card("Relay events (what the relay did)")
        self.events = QListWidget()
        self.events.setWordWrap(True)
        self.events.setMinimumHeight(160)
        card.body.addWidget(self.events)
        card.body.addWidget(_caption("Receiver outcomes (frames rejected, replays blocked, link closed) are shown on "
                                     "the endpoint screens. The relay cannot observe them."))
        return card

    # -------------------------------------------------------------- behaviour
    def _apply_mode(self) -> None:
        lan = self.combo_mode.currentIndex() == 1
        self.combo_listen.clear()
        if lan:
            for ip, kind in local_ipv4_addresses():
                self.combo_listen.addItem(ip, ip)
            self.combo_listen.setEditable(True)
            self.mode_pill.set("LAN lab", "warn")
        else:
            self.combo_listen.addItem("127.0.0.1", "127.0.0.1")
            self.combo_listen.setEditable(False)
            self.edit_dest.setText("127.0.0.1")
            self.mode_pill.set("Localhost", "neutral")

    def record_metrics_path(self, path) -> None:
        """Start (path) or stop (None) the relay's per-second metrics CSV."""
        if path:
            self.ctrl.start_metrics(path)
        else:
            self.ctrl.stop_metrics()
        self.btn_metrics.setText("Stop metrics" if path else "Record metrics…")
        self.btn_metrics.blockSignals(True)
        self.btn_metrics.setChecked(bool(path))
        self.btn_metrics.blockSignals(False)

    def _toggle_metrics(self, on: bool) -> None:
        if not on:
            self.record_metrics_path(None)
            return
        path, _ = QFileDialog.getSaveFileName(self, "Record relay metrics CSV", str(Path.home() / "metrics_relay.csv"),
                                              "CSV (*.csv)")
        self.record_metrics_path(path or None)

    def start_relay(self) -> bool:
        try:
            cfg = RelayConfig(self.combo_listen.currentText().strip(), self.spin_listen.value(),
                              self.edit_dest.text().strip(), self.spin_dest.value())
            self.ctrl.start(cfg)
        except (RelayScopeError, NetError, ValueError, RuntimeError) as exc:
            self.banner.show_message(f"Couldn't start the relay: {exc}", "danger")
            return False
        self.banner.hide()
        self.refresh()
        return True

    def stop_relay(self) -> None:
        self.ctrl.stop()                 # also stops a running metrics recording
        self.record_metrics_path(None)
        self.refresh()

    def current_spec(self) -> AttackSpec:
        return AttackSpec(self.combo_scn.currentData(), self.combo_dir.currentText(), self.spin_frame.value(),
                          self.spin_count.value(), self.spin_delay.value(), self.spin_seed.value())

    def arm(self) -> bool:
        if not self.ctrl.running:
            self.banner.show_message("Start the relay before arming a scenario.", "warn")
            return False
        spec = self.current_spec()
        self.ctrl.arm(None if spec.scenario == "AC-0" else spec)
        return True

    def _on_event(self, ev: dict) -> None:
        ts = time.strftime("%H:%M:%S", time.localtime(ev["t_wall"])) + f".{int(ev['t_wall'] * 1000) % 1000:03d}"
        self.events.insertItem(0, f"{ts}  [{ev['kind']}]  {ev['detail']}")
        if ev["kind"] == "scenario":
            self.armed_label.setText(ev["detail"])
        while self.events.count() > 300:
            self.events.takeItem(self.events.count() - 1)

    def refresh(self) -> None:
        snap = self.ctrl.snapshot()
        running = snap is not None
        self.btn_start.setEnabled(not running)
        self.btn_stop.setEnabled(running)
        for w in (self.combo_mode, self.combo_listen, self.spin_listen, self.edit_dest, self.spin_dest, self.btn_back):
            w.setEnabled(not running)
        if not running:
            self.status_pill.set("Stopped", "neutral")
            return
        state = snap["state"]
        self.status_pill.set({"linked": "Relaying session", "listening": f"Listening on {snap['listen'][0]}:{snap['listen'][1]}"}
                             .get(state, state.title()), "ok" if state == "linked" else "accent")
        sl, dl = snap["source_link"], snap["destination_link"]
        self.src_link.setText(f"Source link: {sl['status']}" + (f" · peer {sl['peer'][0]}:{sl['peer'][1]}" if sl.get("peer") else ""))
        self.dst_link.setText(f"Destination link: {dl['status']} · {snap['destination'][0]}:{snap['destination'][1]}")
        obs = snap["observer"]
        hello = obs["public_handshake"].get("HELLO")
        self.public_meta.setText("Visible in clear (metadata): " + (f"suite {hello['suite']}, {hello['rate']} Hz, "
                                 f"{hello['chunk_ms']} ms, salts" if hello else "nothing yet")
                                 + f" · rejected clients {snap['rejected_clients']} · sessions {snap['sessions']}")
        t = self.tiles
        t["s2d"].set(f"{obs['frames']['S2D']:,}")
        t["d2s"].set(f"{obs['frames']['D2S']:,}")
        t["size"].set(f"{obs['most_common_wire_size']} B" if obs["most_common_wire_size"] else "—")
        t["rate"].set(f"{obs['fps']['S2D']} /s")
        ent, chi = obs["entropy_bits_per_byte"], obs["chi_square_uniform"]
        t["entropy"].set(f"{ent:.3f} bit/B" if ent is not None else "—")
        t["chi"].set(f"{chi:.0f} (255 dof)" if chi is not None else "—")
        self._fill_table(snap["records"][-100:])

    def _fill_table(self, records: list[dict]) -> None:
        sig = (len(records), records[-1]["t_wall"] if records else None)
        if sig == self._table_sig:  # nothing new: skip the work entirely
            return
        self._table_sig = sig
        self.table.setUpdatesEnabled(False)
        try:
            if self.table.rowCount() != len(records):
                self.table.setRowCount(len(records))
            for row, r in enumerate(reversed(records)):
                ts = time.strftime("%H:%M:%S", time.localtime(r["t_wall"])) + f".{int(r['t_wall'] * 1000) % 1000:03d}"
                vals = [ts, r["direction"], r["msg_type"], "" if r["seq"] is None else str(r["seq"]), str(r["payload_len"]),
                        r["action"], " ".join(r["preview"][i:i + 4] for i in range(0, len(r["preview"]), 4))]
                for col, v in enumerate(vals):
                    item = self.table.item(row, col)
                    if item is None:  # create items once, then only update their text
                        item = QTableWidgetItem()
                        self.table.setItem(row, col, item)
                    item.setText(v)
                    if col == 5:
                        item.setForeground(Qt.GlobalColor.darkRed if v != "forwarded" else self.table.palette().text().color())
        finally:
            self.table.setUpdatesEnabled(True)

    def shutdown(self) -> None:
        self.timer.stop()
        self.ctrl.stop()

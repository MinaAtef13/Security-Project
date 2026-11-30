"""Reusable widgets: cards, status pills, encryption pipeline, waveform, metric tiles, alerts, log."""

from __future__ import annotations

import logging
import math
import time
from typing import Optional

from PySide6.QtCore import QObject, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QSizePolicy,
    QStyle,
    QVBoxLayout,
    QWidget,
    QApplication,
)

from ..app.logsanitize import sanitize
from .theme import COLORS, SPACE, mono_font, pill_style


def std_icon(name: str) -> QIcon:
    return QApplication.style().standardIcon(getattr(QStyle.StandardPixmap, name))


def drawn_icon(kind: str, color: Optional[str] = None, size: int = 18) -> QIcon:
    """Simple self-drawn icons (lock, shield, mic, mic_off, relay)."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color or COLORS["text"]), 1.6)
    p.setPen(pen)
    s = size
    if kind == "lock":
        p.drawRoundedRect(QRectF(s * .2, s * .45, s * .6, s * .45), 2, 2)
        path = QPainterPath()
        path.moveTo(s * .32, s * .45)
        path.cubicTo(s * .32, s * .1, s * .68, s * .1, s * .68, s * .45)
        p.drawPath(path)
    elif kind == "shield":
        path = QPainterPath()
        path.moveTo(s * .5, s * .08)
        path.lineTo(s * .85, s * .22)
        path.cubicTo(s * .85, s * .6, s * .7, s * .8, s * .5, s * .92)
        path.cubicTo(s * .3, s * .8, s * .15, s * .6, s * .15, s * .22)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(int(s * .35), int(s * .5), int(s * .47), int(s * .62))
        p.drawLine(int(s * .47), int(s * .62), int(s * .68), int(s * .36))
    elif kind in ("mic", "mic_off"):
        p.drawRoundedRect(QRectF(s * .36, s * .1, s * .28, s * .48), s * .14, s * .14)
        path = QPainterPath()
        path.moveTo(s * .24, s * .45)
        path.cubicTo(s * .24, s * .8, s * .76, s * .8, s * .76, s * .45)
        p.drawPath(path)
        p.drawLine(int(s * .5), int(s * .74), int(s * .5), int(s * .9))
        if kind == "mic_off":
            p.setPen(QPen(QColor(COLORS["danger"]), 1.8))
            p.drawLine(int(s * .15), int(s * .15), int(s * .85), int(s * .85))
    elif kind == "relay":
        p.drawLine(int(s * .12), int(s * .35), int(s * .85), int(s * .35))
        p.drawLine(int(s * .7), int(s * .2), int(s * .85), int(s * .35))
        p.drawLine(int(s * .15), int(s * .68), int(s * .88), int(s * .68))
        p.drawLine(int(s * .15), int(s * .68), int(s * .3), int(s * .83))
    p.end()
    return QIcon(pm)


class Card(QFrame):
    def __init__(self, title: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(2 * SPACE, int(1.5 * SPACE), 2 * SPACE, 2 * SPACE)
        self.body.setSpacing(SPACE)
        t = QLabel(title)
        t.setObjectName("cardTitle")
        self.body.addWidget(t)


class StatusPill(QLabel):
    def __init__(self, text: str = "", kind: str = "neutral") -> None:
        super().__init__()
        self.set(text, kind)

    def set(self, text: str, kind: str = "neutral") -> None:
        self.kind = kind
        self.setText(text)
        self.setStyleSheet(pill_style(kind))


class PipelineView(QWidget):
    """L0 encoding -> Affine mod 25 -> Playfair 5x5 -> AES-256-GCM; chips turn active in a confirmed session."""

    STAGES = [("L0 encoding · 4 letters/byte", "neutral"), ("Affine · mod 25", "neutral"),
              ("Playfair · 5×5", "neutral"), ("AES-256-GCM", "ok")]

    def __init__(self) -> None:
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.chips: list[StatusPill] = []
        for i, (label, _) in enumerate(self.STAGES):
            chip = StatusPill(label)
            self.chips.append(chip)
            row.addWidget(chip)
            if i < len(self.STAGES) - 1:
                arrow = QLabel("→")
                arrow.setObjectName("caption")
                row.addWidget(arrow)
        row.addStretch(1)
        self.set_active(False)

    def set_active(self, active: bool) -> None:
        for chip, (label, kind) in zip(self.chips, self.STAGES):
            chip.set(label, (kind if kind != "neutral" else "accent") if active else "neutral")
            chip.setToolTip("Active in the confirmed session" if active else "Inactive until the session is confirmed")


class WaveformView(QWidget):
    def __init__(self, label: str, color_key: str) -> None:
        super().__init__()
        self.label, self.color_key = label, color_key
        self.levels: list[float] = []
        self.setMinimumHeight(72)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_levels(self, levels: list[float]) -> None:
        self.levels = levels[-160:]
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QColor(COLORS["neutral_bg"]))
        p.setPen(QColor(COLORS["muted"]))
        p.drawText(8, 14, self.label)
        mid = h / 2 + 6
        p.setPen(QPen(QColor(COLORS["border"]), 1))
        p.drawLine(70, int(mid), w - 8, int(mid))
        if not self.levels:
            p.setPen(QColor(COLORS["muted"]))
            p.drawText(80, int(mid) - 4, "no audio")
            return
        bars = self.levels
        span = (w - 80) / max(1, 160)
        color = QColor(COLORS[self.color_key])
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color)
        for i, lvl in enumerate(bars):
            # peak level on a dB scale (-60 dBFS .. 0 dBFS) so quiet and loud passages stay distinguishable
            db = 20 * math.log10(lvl) if lvl > 1e-6 else -120.0
            frac = max(0.0, min(1.0, (db + 60) / 60))
            bh = max(1.0, frac * (h / 2 - 10))
            p.drawRect(QRectF(74 + i * span, mid - bh, max(1.0, span - 1), 2 * bh))


class MetricTile(QFrame):
    def __init__(self, caption: str, tooltip: str = "") -> None:
        super().__init__()
        self.setObjectName("tile")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(SPACE + 2, SPACE, SPACE + 2, SPACE)
        lay.setSpacing(2)
        cap = QLabel(caption)
        cap.setObjectName("caption")
        self.value = QLabel("—")
        self.value.setObjectName("tileValue")
        lay.addWidget(cap)
        lay.addWidget(self.value)
        if tooltip:
            self.setToolTip(tooltip)

    def set(self, text: str, kind: Optional[str] = None) -> None:
        self.value.setText(text)
        color = {"danger": COLORS["danger"], "warn": COLORS["warn"], "ok": COLORS["ok"]}.get(kind or "", None)
        self.value.setStyleSheet(f"color: {color};" if color else "")


class AlertList(QListWidget):
    ICONS = {"danger": "SP_MessageBoxCritical", "warning": "SP_MessageBoxWarning", "info": "SP_MessageBoxInformation"}

    def __init__(self) -> None:
        super().__init__()
        self.setWordWrap(True)
        self.setMinimumHeight(120)

    def add_alert(self, level: str, text: str) -> None:
        item = QListWidgetItem(std_icon(self.ICONS.get(level, "SP_MessageBoxInformation")),
                               f"{time.strftime('%H:%M:%S')}  {text}")
        self.insertItem(0, item)
        while self.count() > 200:
            self.takeItem(self.count() - 1)

    def texts(self) -> list[str]:
        return [self.item(i).text() for i in range(self.count())]


class LogEmitter(QObject):
    line = Signal(str)


class GuiLogHandler(logging.Handler):
    """Forwards securevoice log records to a widget through a Qt signal (thread-safe), sanitized."""

    def __init__(self, emitter: LogEmitter) -> None:
        super().__init__(logging.INFO)
        self.emitter = emitter
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.emitter.line.emit(sanitize(self.format(record)))
        except RuntimeError:  # widget already destroyed during shutdown
            pass


class LogView(QPlainTextEdit):
    def __init__(self) -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setMaximumBlockCount(1000)
        self.setFont(mono_font(9))
        self.setMinimumHeight(120)

    def append_line(self, text: str) -> None:
        self.appendPlainText(sanitize(text))


class Banner(QFrame):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("banner")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(SPACE + 4, SPACE, SPACE, SPACE)
        self.icon = QLabel()
        self.text = QLabel()
        self.text.setWordWrap(True)
        lay.addWidget(self.icon)
        lay.addWidget(self.text, 1)
        self.hide()

    def show_message(self, text: str, kind: str = "danger") -> None:
        fg, bg = {"danger": ("danger", "danger_bg"), "warn": ("warn", "warn_bg"), "ok": ("ok", "ok_bg"),
                  "info": ("accent", "accent_bg")}[kind]
        self.setStyleSheet(f"QFrame#banner {{ background: {COLORS[bg]}; }} QLabel {{ color: {COLORS[fg]}; }}")
        name = {"danger": "SP_MessageBoxCritical", "warn": "SP_MessageBoxWarning"}.get(kind, "SP_MessageBoxInformation")
        self.icon.setPixmap(std_icon(name).pixmap(18, 18))
        self.text.setText(text)
        self.show()

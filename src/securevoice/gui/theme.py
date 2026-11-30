"""Visual system: Fusion style, light/dark palettes, type scale, 8 px spacing, status colors."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

SPACE = 8
LIGHT = {
    "window": "#f6f5f2", "card": "#ffffff", "text": "#1f1f1d", "muted": "#5f5e5a", "border": "#d9d7cf",
    "accent": "#185fa5", "accent_bg": "#e6f1fb",
    "ok": "#27500a", "ok_bg": "#eaf3de", "warn": "#633806", "warn_bg": "#faeeda",
    "danger": "#791f1f", "danger_bg": "#fcebeb", "neutral_bg": "#efeee9",
    "wave_tx": "#378add", "wave_rx": "#1d9e75",
}
DARK = {
    "window": "#1e1e1c", "card": "#2a2a28", "text": "#ecebe6", "muted": "#b4b2a9", "border": "#444441",
    "accent": "#85b7eb", "accent_bg": "#0c447c",
    "ok": "#c0dd97", "ok_bg": "#27500a", "warn": "#fac775", "warn_bg": "#633806",
    "danger": "#f7c1c1", "danger_bg": "#791f1f", "neutral_bg": "#363634",
    "wave_tx": "#85b7eb", "wave_rx": "#5dcaa5",
}
COLORS = dict(LIGHT)


def mono_font(point_size: int = 9) -> QFont:
    for family in ("Cascadia Mono", "Consolas"):
        if family in QFontDatabase.families():
            return QFont(family, point_size)
    f = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    f.setPointSize(point_size)
    return f


def apply_theme(app: QApplication, dark: bool | None = None) -> dict:
    app.setStyle("Fusion")
    if dark is None:
        dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    COLORS.clear()
    COLORS.update(DARK if dark else LIGHT)
    c = COLORS
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(c["window"]))
    pal.setColor(QPalette.ColorRole.Base, QColor(c["card"]))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(c["neutral_bg"]))
    pal.setColor(QPalette.ColorRole.Button, QColor(c["card"]))
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText):
        pal.setColor(role, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(c["muted"]))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(c["accent"]))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.ColorRole.Mid, QColor(c["border"]))
    app.setPalette(pal)
    font = QFont("Segoe UI", 10)
    app.setFont(font)
    app.setStyleSheet(f"""
        QFrame#card {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 8px; }}
        QLabel#cardTitle {{ color: {c['muted']}; font-size: 9pt; font-weight: 600; }}
        QLabel#caption {{ color: {c['muted']}; font-size: 9pt; }}
        QLabel#pageTitle {{ font-size: 14pt; font-weight: 600; }}
        QLabel#fieldError {{ color: {c['danger']}; font-size: 9pt; }}
        QFrame#tile {{ background: {c['neutral_bg']}; border-radius: 6px; }}
        QLabel#tileValue {{ font-size: 12pt; font-weight: 600; }}
        QFrame#banner {{ border-radius: 6px; }}
        QPushButton {{ padding: 5px 12px; border: 1px solid {c['border']}; border-radius: 6px; background: {c['card']}; }}
        QPushButton:hover {{ border-color: {c['accent']}; }}
        QPushButton:disabled {{ color: {c['muted']}; }}
        QPushButton#primary {{ background: {c['accent']}; color: #ffffff; border-color: {c['accent']}; }}
        QPushButton#primary:disabled {{ background: {c['neutral_bg']}; color: {c['muted']}; border-color: {c['border']}; }}
        QPushButton:checked {{ background: {c['warn_bg']}; color: {c['warn']}; }}
        QLineEdit, QComboBox, QSpinBox {{ padding: 3px 6px; border: 1px solid {c['border']}; border-radius: 6px; background: {c['card']}; }}
        QTableWidget {{ border: none; gridline-color: {c['border']}; }}
        QPlainTextEdit, QListWidget {{ border: 1px solid {c['border']}; border-radius: 6px; background: {c['card']}; }}
    """)
    return c


def pill_style(kind: str) -> str:
    c = COLORS
    fg, bg = {"ok": (c["ok"], c["ok_bg"]), "warn": (c["warn"], c["warn_bg"]), "danger": (c["danger"], c["danger_bg"]),
              "accent": (c["accent"], c["accent_bg"])}.get(kind, (c["muted"], c["neutral_bg"]))
    return f"color: {fg}; background: {bg}; border-radius: 6px; padding: 3px 10px; font-size: 9pt; font-weight: 600;"

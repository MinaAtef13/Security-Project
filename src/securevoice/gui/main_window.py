"""Main window: role picker, then the Source/Destination endpoint page or the lab relay page."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QSize
from PySide6.QtWidgets import (
    QButtonGroup,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QRadioButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ..version import version_string
from .endpoint_page import EndpointPage
from .relay_page import RelayPage
from .theme import SPACE
from .widgets import drawn_icon

ROLES = [
    ("source", "Source", "mic", "Endpoint. Sends and receives encrypted audio; usually connects."),
    ("destination", "Destination", "shield", "Endpoint. Sends and receives encrypted audio; usually listens."),
    ("relay", "Lab relay", "relay", "MITM simulation between the endpoints. No keys, ciphertext only."),
]


class RolePicker(QWidget):
    def __init__(self, on_pick) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6 * SPACE, 6 * SPACE, 6 * SPACE, 6 * SPACE)
        lay.setSpacing(2 * SPACE)
        title = QLabel("SecureVoice")
        title.setObjectName("pageTitle")
        sub = QLabel("Encrypted two-way voice: Affine → Playfair → AES-256-GCM. Choose this laptop's role.")
        sub.setObjectName("caption")
        lay.addWidget(title)
        lay.addWidget(sub)
        row = QHBoxLayout()
        row.setSpacing(2 * SPACE)
        self.buttons = {}
        for key, name, icon, desc in ROLES:
            b = QPushButton(drawn_icon(icon, size=28), f"  {name}\n  {desc}")
            b.setIconSize(QSize(28, 28))
            b.setMinimumHeight(96)
            b.setStyleSheet("text-align: left; padding: 12px;")
            b.clicked.connect(lambda _=False, k=key: on_pick(k, self.lan_selected()))
            self.buttons[key] = b
            row.addWidget(b, 1)
        lay.addLayout(row)
        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel("Mode"))
        self.rb_local = QRadioButton("Localhost (safe default, binds 127.0.0.1 only)")
        self.rb_lan = QRadioButton("LAN lab (bind a selected lab interface)")
        self.rb_local.setChecked(True)
        group = QButtonGroup(self)
        group.addButton(self.rb_local)
        group.addButton(self.rb_lan)
        mode_row.addWidget(self.rb_local)
        mode_row.addWidget(self.rb_lan)
        mode_row.addStretch(1)
        lay.addLayout(mode_row)
        steps = QLabel("Startup order: 1. Destination → Listen. 2. Optional: Lab relay → Start relay. "
                       "3. Source → Connect (to the Destination, or to the relay for MITM experiments). "
                       "Both endpoints load the same key bundle; the relay never gets it.")
        steps.setObjectName("caption")
        steps.setWordWrap(True)
        lay.addWidget(steps)
        lay.addStretch(1)

    def lan_selected(self) -> bool:
        return self.rb_lan.isChecked()


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"SecureVoice {version_string()}")
        self.setWindowIcon(drawn_icon("shield", size=32))
        self.stack = QStackedWidget()
        self.picker = RolePicker(self.open_role)
        self.stack.addWidget(self.picker)
        self.setCentralWidget(self.stack)
        self.page: Optional[QWidget] = None

    def open_role(self, role: str, lan: bool = False) -> QWidget:
        self._close_page()
        page = RelayPage(lan) if role == "relay" else EndpointPage(role, lan)
        page.change_role.connect(self._back_to_picker)
        self.page = page
        self.stack.addWidget(page)
        self.stack.setCurrentWidget(page)
        self.setWindowTitle(f"SecureVoice {version_string()} · {'Lab relay' if role == 'relay' else role.title()}")
        return page

    def _back_to_picker(self) -> None:
        self._close_page()
        self.stack.setCurrentWidget(self.picker)
        self.setWindowTitle(f"SecureVoice {version_string()}")

    def _close_page(self) -> None:
        if self.page is not None:
            self.page.shutdown()
            self.stack.removeWidget(self.page)
            self.page.deleteLater()
            self.page = None

    def closeEvent(self, event) -> None:  # noqa: N802
        self._close_page()  # BYE, stop audio, join workers, finalize WAV files
        event.accept()

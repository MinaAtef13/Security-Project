"""GUI tests run headless (Qt offscreen platform) with QtTest; no pytest-qt needed."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import time  # noqa: E402

import pytest  # noqa: E402
from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from securevoice.audio import AudioFormat, write_wav  # noqa: E402
from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.gui.theme import apply_theme  # noqa: E402


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    apply_theme(app, dark=False)
    yield app
    # Orderly Qt teardown before the interpreter exits (otherwise the test process can crash
    # with 0xC0000409 during interpreter shutdown; the real app, which runs app.exec(), exits cleanly).
    for w in app.topLevelWidgets():
        if hasattr(w, "shutdown"):
            w.shutdown()
        w.close()
        w.deleteLater()
    run_loop(200)
    app.quit()
    app.shutdown()


def run_loop(ms: int) -> None:
    """Run the real Qt event loop for ms. (QTest.qWait was found to starve Python worker
    threads: ~14 instead of 50 frames/s, so it must not be used for timing-sensitive waits.)"""
    loop = QEventLoop()
    QTimer.singleShot(ms, loop.quit)
    loop.exec()


def wait_for(pred, timeout=10.0, step_ms=20) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        run_loop(step_ms)
        if pred():
            return True
    return pred()


@pytest.fixture
def fixtures(tmp_path):
    fmt = AudioFormat()
    up, down = tmp_path / "up.wav", tmp_path / "down.wav"
    write_wav(up, syn.speech_like(1.0), fmt)
    write_wav(down, syn.chirp(300, 3400, 0.8), fmt)
    return {"up": str(up), "down": str(down), "dir": tmp_path}

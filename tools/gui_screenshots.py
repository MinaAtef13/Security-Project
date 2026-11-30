"""Capture REAL screenshots of the running SecureVoice GUI (normal Windows platform, live localhost session).

  .venv\\Scripts\\python.exe tools\\gui_screenshots.py [--out docs\\screenshots] [--seconds 14] [--dark]

Opens four windows for ~30 s: role picker, Destination (listens on 50020), Lab relay (50021) and
Source. Uses a throwaway key bundle in a temp folder (deleted afterwards), synthetic/WAV fixture
audio and no speakers. The relay runs AC-1 (bit flips) and then AC-3 (replay), so the endpoint
alerts and counters in the images come from real events, not staged text.
Waits use a real Qt event loop (QTest.qWait starves Python worker threads).
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from PySide6.QtCore import QEventLoop, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from securevoice.app.controller import SessionState  # noqa: E402
from securevoice.gui.main_window import MainWindow  # noqa: E402
from securevoice.gui.theme import apply_theme  # noqa: E402


def run_loop(ms: int) -> None:
    loop = QEventLoop()
    QTimer.singleShot(ms, loop.quit)
    loop.exec()


def wait(pred, seconds: float) -> bool:
    for _ in range(int(seconds * 20)):
        run_loop(50)
        if pred():
            return True
    return pred()


def grab_full(page, path: Path) -> None:
    """Whole scrollable page (all cards), not only the visible part of the window."""
    page.scroll.widget().grab().save(str(path))


def main() -> int:
    import faulthandler
    import os
    # Watchdog: if the run ever stalls, periodically dump every thread's stack to a file.
    dump_path = os.environ.get("SV_STACK_DUMP")
    if dump_path:
        faulthandler.dump_traceback_later(30, repeat=True, file=open(dump_path, "w"))
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "docs" / "screenshots"))
    ap.add_argument("--seconds", type=float, default=14.0)
    ap.add_argument("--dark", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    app = QApplication(sys.argv[:1])
    apply_theme(app, dark=args.dark)
    sfx = "_dark" if args.dark else ""
    tmp = Path(tempfile.mkdtemp(prefix="sv_shots_"))
    wins = []
    try:
        picker = MainWindow()
        picker.resize(1200, 520)
        picker.show()
        wins.append(picker)
        run_loop(500)
        picker.grab().save(str(out / f"01_role_picker{sfx}.png"))

        wd, wr, ws = MainWindow(), MainWindow(), MainWindow()
        for i, w in enumerate((wd, wr, ws)):
            w.resize(1200, 1000)
            w.move(40 + 30 * i, 40 + 30 * i)
            w.show()
            wins.append(w)
        dest, relay, src = wd.open_role("destination"), wr.open_role("relay"), ws.open_role("source")
        key = str(tmp / "screenshot-demo.svkey")
        dest.create_bundle_path(key)
        src.load_bundle_path(key)
        dest.do_listen()                      # documented default: 127.0.0.1:50020
        if not wait(lambda: dest.ctrl.listen_address is not None, 5):
            print("destination could not listen:", dest.ctrl.detail)
            return 1
        relay.start_relay()                   # 127.0.0.1:50021 -> 127.0.0.1:50020
        relay.combo_scn.setCurrentIndex(relay.combo_scn.findData("AC-1"))
        relay.spin_frame.setValue(150)
        relay.spin_count.setValue(3)
        relay.arm()
        src.spin_remote.setValue(50021)       # Source connects to the relay
        src.do_connect()
        if not wait(lambda: dest.ctrl.state is SessionState.SECURE and src.ctrl.state is SessionState.SECURE, 10):
            print("session did not become secure:", dest.ctrl.detail, src.ctrl.detail)
            return 1
        fixture = ROOT / "recordings" / "fixtures" / "speech_like_60s.wav"
        if fixture.exists():
            src.set_input_wav(str(fixture))
        dest.start_audio()
        src.start_audio()
        run_loop(int(args.seconds * 500))
        relay.combo_scn.setCurrentIndex(relay.combo_scn.findData("AC-3"))
        relay.spin_frame.setValue(100)        # a new policy counts audio frames from the moment it is armed
        relay.spin_count.setValue(2)
        relay.arm()
        run_loop(int(args.seconds * 500))
        for w in (wd, wr, ws):
            w.raise_()
            run_loop(300)
        wd.grab().save(str(out / f"02_destination_window{sfx}.png"))
        grab_full(dest, out / f"03_destination_full_page{sfx}.png")
        wr.grab().save(str(out / f"04_lab_relay_window{sfx}.png"))
        grab_full(relay, out / f"05_lab_relay_full_page{sfx}.png")
        grab_full(src, out / f"06_source_full_page{sfx}.png")
        d, s = dest.ctrl, src.ctrl
        print(f"states {d.state.value}/{s.state.value} | dest auth_failures={d.channel.stats.auth_failures} "
              f"seq_rejects={d.channel.stats.seq_rejects} seq_gaps={d.channel.stats.seq_gaps} | "
              f"dest rx {d.link.stats.chunks_received} chunks, src send_dropped={s.channel.conn.stats.send_dropped}")
        src.do_disconnect()
        wait(lambda: dest.ctrl.state is SessionState.CLOSED, 6)
        run_loop(400)
        wd.grab().save(str(out / f"07_destination_after_disconnect{sfx}.png"))
    finally:
        for w in wins:
            w.close()
            w.deleteLater()
        run_loop(300)
        shutil.rmtree(tmp, ignore_errors=True)
    for p in sorted(out.glob(f"*{sfx}.png")):
        print("saved", p.name, flush=True)
    app.quit()
    app.shutdown()  # orderly Qt teardown before interpreter exit
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""GT-01..GT-12: SecureVoice GUI on the offscreen platform (real controllers, real localhost sockets)."""

import base64
import threading
import time

import pytest
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QLabel, QLineEdit, QListWidget, QPlainTextEdit

from conftest import run_loop, wait_for
from netutil import FrameProxy
from securevoice.app.controller import SessionState
from securevoice.app.logsanitize import sanitize
from securevoice.audio import AudioFormat, load_wav
from securevoice.crypto.keys import load_bundle
from securevoice.version import version_string
from securevoice.gui.endpoint_page import EndpointPage
from securevoice.gui.main_window import MainWindow
from securevoice.gui.relay_page import RelayPage
from securevoice.protocol.header import HEADER_SIZE, FrameHeader, MsgType

FMT = AudioFormat()


def all_text(widget) -> str:
    parts = []
    for cls in (QLabel, QLineEdit):
        parts += [w.text() for w in widget.findChildren(cls)]
    parts += [w.toPlainText() for w in widget.findChildren(QPlainTextEdit)]
    for lw in widget.findChildren(QListWidget):
        parts += [lw.item(i).text() for i in range(lw.count())]
    return "\n".join(parts)


def secure_pair(tmp_path, dest_port=0, src_target_port=None):
    dest, src = EndpointPage("destination"), EndpointPage("source")
    key = str(tmp_path / "lab.svkey")
    assert dest.create_bundle_path(key) and src.load_bundle_path(key)
    dest.spin_bind.setValue(dest_port)
    dest.do_listen()
    assert wait_for(lambda: dest.ctrl.listen_address is not None)
    src.spin_remote.setValue(src_target_port or dest.ctrl.listen_address[1])
    return dest, src


def connect_and_wait(dest, src):
    src.do_connect()
    assert wait_for(lambda: dest.ctrl.state is SessionState.SECURE and src.ctrl.state is SessionState.SECURE)
    assert wait_for(lambda: dest.btn_audio.isEnabled() and src.btn_audio.isEnabled())  # GUI caught up (queued signals)


def no_worker_threads() -> bool:
    return not [t for t in threading.enumerate() if t.is_alive() and t.name.startswith(("sv-endpoint", "sv-voice"))]


def test_gt01_all_role_pages_build(qapp):
    """GT-01 — Main window and every role page build

    Expected: Window title contains 'Lab relay'; each page has the expected class"""
    w = MainWindow()
    w.show()
    for role, cls in (("destination", EndpointPage), ("source", EndpointPage), ("relay", RelayPage)):
        page = w.open_role(role)
        assert isinstance(page, cls)
    assert "Lab relay" in w.windowTitle()
    w.close()


def test_gt02_validation_and_missing_key_messages(qapp):
    """GT-02 — Input validation and missing-key messages

    Expected: Field errors for non-localhost/invalid IPv4/wildcard bind; banner asks for a key bundle"""
    page = EndpointPage("source")
    page.edit_remote.setText("10.0.0.5")            # not allowed in Localhost mode
    page.do_connect()
    assert "Localhost mode only allows 127.0.0.1" in page.err_remote.text()
    page.edit_remote.setText("not-an-ip")
    page.do_connect()
    assert "IPv4" in page.err_remote.text()
    page.edit_remote.setText("127.0.0.1")
    page.do_connect()                                 # valid address, but no key bundle yet
    assert not page.banner.isHidden() and "key bundle" in page.banner.text.text()
    page.combo_mode.setCurrentIndex(1)                # LAN lab
    page.combo_bind.setEditText("0.0.0.0")
    page.do_listen()
    assert "specific lab interface" in page.err_bind.text()
    page.shutdown()


def test_gt03_key_workflow_never_shows_secrets(qapp, tmp_path):
    """GT-03 — Key workflow shows fingerprints only, never secrets

    Expected: Fingerprint shown; parameters only on request and never logged; bad bundle gives a clear error; no key bytes in any widget"""
    page = EndpointPage("destination")
    key = tmp_path / "lab.svkey"
    assert page.create_bundle_path(str(key))
    bundle = page.ctrl.bundle
    assert bundle.fingerprint in page.key_fp.text()
    page.btn_show_params.setChecked(True)            # educational classical parameters (endpoint only)
    assert "Affine a=" in page.params_label.text()
    qapp.processEvents()
    text = all_text(page) + page.log.toPlainText()
    for secret in (base64.b64encode(bundle.master_key).decode(), bundle.master_key.hex()):
        assert secret not in text
    assert "Affine a=" not in page.log.toPlainText()  # parameters are never logged
    bad = tmp_path / "bad.svkey"
    bad.write_text("garbage")
    assert not page.load_bundle_path(str(bad)) and "Couldn't load" in page.banner.text.text()
    page.shutdown()


def test_gt04_full_encrypted_session_through_the_gui(qapp, tmp_path, fixtures):
    """GT-04 — Full encrypted session driven through the GUI

    Expected: AES verified; EOS both ways; metrics populated; both CLOSED with 'peer disconnected'; WAV byte-exact; no worker threads"""
    dest, src = secure_pair(tmp_path)
    connect_and_wait(dest, src)
    assert dest.pipeline.chips[3].kind == "ok" and "verified" in dest.aes_label.text()
    rx_dest, rx_src = str(tmp_path / "rx_dest.wav"), str(tmp_path / "rx_src.wav")
    dest.set_input_wav(fixtures["down"]); dest.set_output_wav(rx_dest)
    src.set_input_wav(fixtures["up"]); src.set_output_wav(rx_src)
    assert dest.start_audio() and src.start_audio()
    assert wait_for(lambda: all(p.ctrl.link and p.ctrl.link.stats.eos_received and p.ctrl.link.stats.eos_sent
                                for p in (dest, src)), timeout=15)
    qapp.processEvents()
    assert dest.tiles["frames"].value.text() != "—" and dest.wave_rx.levels
    src.do_disconnect()
    assert wait_for(lambda: src.ctrl.state is SessionState.CLOSED and dest.ctrl.state is SessionState.CLOSED)
    assert "peer disconnected" in dest.ctrl.detail
    # Destination started audio first, so it received the Source's whole stream byte-exact.
    assert load_wav(rx_dest, FMT, strict=True)[0] == load_wav(fixtures["up"], FMT)[0]
    # Audio arriving before an endpoint presses "Start audio" is discarded by design (not buffered), so the
    # Source's recording is an exact tail of the Destination's fixture.
    got, sent = load_wav(rx_src, FMT, strict=True)[0], load_wav(fixtures["down"], FMT)[0]
    assert len(got) > len(sent) // 2 and sent.endswith(got)
    dest.shutdown(); src.shutdown()
    assert wait_for(no_worker_threads, timeout=5)


def test_gt05_tampering_raises_endpoint_alerts(qapp, tmp_path, fixtures):
    """GT-05 — Relay tampering raises alerts on the destination only

    Expected: Destination alert, auth tile = 2 and log entry; source has no alert"""
    count = {"n": 0}

    def hook(direction, index, frame):
        if direction == "c2u" and FrameHeader.unpack(frame[:HEADER_SIZE]).msg_type is MsgType.AUDIO:
            count["n"] += 1
            if count["n"] in (5, 6):
                f = bytearray(frame); f[HEADER_SIZE + 3] ^= 0x10
                return [bytes(f)]
        return [frame]

    dest, src = secure_pair(tmp_path)
    proxy = FrameProxy(dest.ctrl.listen_address[1], hook)
    src.spin_remote.setValue(proxy.port)
    connect_and_wait(dest, src)
    src.set_input_wav(fixtures["up"])
    assert dest.combo_in_kind.currentText() == "Synthetic speech-like"  # localhost default input
    assert dest.start_audio() and src.start_audio()
    assert wait_for(lambda: any("failed AES-GCM authentication" in t for t in dest.alerts.texts()), timeout=10)
    assert wait_for(lambda: dest.tiles["auth"].value.text() == "2")
    assert wait_for(lambda: "failed AES-GCM authentication" in dest.log.toPlainText())
    # each endpoint shows only its own evidence, even with both endpoints in one process
    assert "failed AES-GCM" not in src.log.toPlainText() and src.alerts.count() == 0
    dest.shutdown(); src.shutdown(); proxy.close()


@pytest.mark.timing
def test_gt06_ui_stays_responsive_during_connect_and_handshake(qapp, tmp_path):
    """GT-06 — UI event loop stays responsive during connect and handshake

    Expected: Largest event-loop gap < 100 ms"""
    dest, src = secure_pair(tmp_path)
    gaps, last = [], [time.monotonic()]

    def tick():
        now = time.monotonic()
        gaps.append(now - last[0])
        last[0] = now

    timer = QTimer()
    timer.setInterval(10)
    timer.timeout.connect(tick)
    timer.start()
    connect_and_wait(dest, src)
    timer.stop()
    assert max(gaps) < 0.1, f"event loop stalled for {max(gaps) * 1000:.0f} ms"
    dest.shutdown(); src.shutdown()


def test_gt07_closing_window_mid_call_cleans_up(qapp, tmp_path, fixtures):
    """GT-07 — Closing a window mid-call cleans up

    Expected: Peer moves to CLOSED within 8 s; no worker threads left"""
    win_d, win_s = MainWindow(), MainWindow()
    dest, src = win_d.open_role("destination"), win_s.open_role("source")
    key = str(tmp_path / "lab.svkey")
    dest.create_bundle_path(key); src.load_bundle_path(key)
    dest.spin_bind.setValue(0); dest.do_listen()
    assert wait_for(lambda: dest.ctrl.listen_address is not None)
    src.spin_remote.setValue(dest.ctrl.listen_address[1])
    connect_and_wait(dest, src)
    src.combo_in_kind.setCurrentIndex(2)  # synthetic speech-like, endless
    assert src.start_audio()
    assert wait_for(lambda: dest.ctrl.channel.stats.messages_received > 20)
    win_s.close()                          # user closes the Source window mid-call
    assert wait_for(lambda: dest.ctrl.state is SessionState.CLOSED, timeout=8)
    win_d.close()
    assert wait_for(no_worker_threads, timeout=5)


def test_gt08_relay_page_passthrough_and_scenario(qapp, tmp_path, fixtures):
    """GT-08 — Relay page: passthrough, arming AC-1 and display

    Expected: Destination auth tile = 2; table > 10 rows; events show arm and bit flip; entropy tile; no key or classical parameters on the relay page"""
    dest = EndpointPage("destination")
    key = str(tmp_path / "lab.svkey")
    dest.create_bundle_path(key)
    dest.spin_bind.setValue(0); dest.do_listen()
    assert wait_for(lambda: dest.ctrl.listen_address is not None)
    relay = RelayPage()
    relay.spin_listen.setValue(0); relay.spin_dest.setValue(dest.ctrl.listen_address[1])
    assert relay.start_relay()
    relay.combo_scn.setCurrentIndex(relay.combo_scn.findData("AC-1"))
    relay.spin_frame.setValue(5); relay.spin_count.setValue(2)
    assert relay.arm()
    src = EndpointPage("source")
    src.load_bundle_path(key)
    src.spin_remote.setValue(relay.ctrl.relay.listen_port)
    connect_and_wait(dest, src)
    src.set_input_wav(fixtures["up"])
    assert dest.start_audio() and src.start_audio()
    assert wait_for(lambda: dest.tiles["auth"].value.text() == "2", timeout=10)
    qapp.processEvents()
    assert wait_for(lambda: relay.table.rowCount() > 10)
    events = [relay.events.item(i).text() for i in range(relay.events.count())]
    assert any("flipped 1 bit" in e for e in events) and any("armed AC-1" in e for e in events)
    assert "bit/B" in relay.tiles["entropy"].value.text()
    shown = all_text(relay)
    bundle = load_bundle(key)
    assert bundle.master_key.hex() not in shown.lower()        # the relay page never shows key material
    assert "Affine a=" not in shown and bundle.s2d.playfair_keyword not in shown
    for page in (src, dest):
        page.shutdown()
    relay.shutdown()


@pytest.mark.timing
def test_gt10_gui_does_not_starve_real_time_audio(qapp, tmp_path):
    """GT-10 — GUI process with two endpoints and a relay keeps real-time audio

    Expected: >= 45 frames/s each direction; 0 send drops; 0 gaps

    Regression: with both endpoints AND a relay page in one GUI process, real-time audio must
    still flow at ~50 frames/s per direction without send-queue drops."""
    dest = EndpointPage("destination")
    key = str(tmp_path / "lab.svkey")
    dest.create_bundle_path(key)
    dest.spin_bind.setValue(0); dest.do_listen()
    assert wait_for(lambda: dest.ctrl.listen_address is not None)
    relay = RelayPage()
    relay.spin_listen.setValue(0); relay.spin_dest.setValue(dest.ctrl.listen_address[1])
    assert relay.start_relay()
    src = EndpointPage("source")
    src.load_bundle_path(key)
    src.spin_remote.setValue(relay.ctrl.relay.listen_port)
    connect_and_wait(dest, src)
    assert dest.start_audio() and src.start_audio()   # localhost defaults: synthetic, real-time paced
    t0 = time.monotonic()
    run_loop(3000)
    dt = time.monotonic() - t0
    for p in (dest, src):
        v, c = p.ctrl.link.stats, p.ctrl.channel.conn.stats
        assert v.chunks_received / dt >= 45, f"{p.role}: only {v.chunks_received / dt:.1f} frames/s received"
        assert c.send_dropped == 0 and p.ctrl.channel.stats.seq_gaps == 0
    for p in (src, dest):
        p.shutdown()
    relay.shutdown()


def test_gt11_disconnect_then_reconnect_gets_fresh_session(qapp, tmp_path):
    """GT-11 — Disconnect, listen again and reconnect from the GUI: a fresh secure session

    Expected: First session SECURE, then both CLOSED after Disconnect and no longer busy; the second
    listen/connect reaches SECURE with a different session id; audio flows in the new session with
    0 auth failures; no worker threads remain after shutdown"""
    dest, src = secure_pair(tmp_path)
    connect_and_wait(dest, src)
    sid1 = dest.ctrl.session_id
    assert sid1 and sid1 == src.ctrl.session_id
    src.do_disconnect()
    assert wait_for(lambda: src.ctrl.state is SessionState.CLOSED and dest.ctrl.state is SessionState.CLOSED)
    assert wait_for(lambda: not dest.ctrl.busy and not src.ctrl.busy)
    dest.do_listen()                                   # user presses Listen again
    assert wait_for(lambda: dest.ctrl.state is SessionState.LISTENING)
    src.spin_remote.setValue(dest.ctrl.listen_address[1])
    connect_and_wait(dest, src)
    sid2 = dest.ctrl.session_id
    assert sid2 == src.ctrl.session_id and sid2 != sid1
    assert dest.start_audio() and src.start_audio()
    assert wait_for(lambda: all(p.ctrl.link and p.ctrl.link.stats.chunks_received > 20 for p in (dest, src)), timeout=8)
    assert dest.ctrl.channel.stats.auth_failures == src.ctrl.channel.stats.auth_failures == 0
    dest.shutdown(); src.shutdown()
    assert wait_for(no_worker_threads, timeout=5)


def test_gt12_stop_and_restart_audio_within_one_session(qapp, tmp_path):
    """GT-12 — Stop audio and start it again inside the same secure session

    Expected: After the Source stops and restarts its audio, the session id is unchanged, the Destination
    keeps receiving new Source audio (more than 25 further chunks), the Source's new link receives the
    Destination's audio, and there are 0 auth failures and 0 replay rejects"""
    dest, src = secure_pair(tmp_path)
    connect_and_wait(dest, src)
    sid = dest.ctrl.session_id
    assert dest.start_audio() and src.start_audio()   # localhost defaults: synthetic, real-time paced
    assert wait_for(lambda: dest.ctrl.link.stats.chunks_received > 20, timeout=5)
    src.stop_audio()
    assert src.ctrl.link is None and src.ctrl.state is SessionState.SECURE
    run_loop(300)
    n1 = dest.ctrl.link.stats.chunks_received if dest.ctrl.link else 0
    assert src.start_audio()
    assert wait_for(lambda: dest.ctrl.link is not None and dest.ctrl.link.stats.chunks_received > n1 + 25,
                    timeout=5), (f"destination stopped receiving after the Source restarted audio: "
                                 f"{dest.ctrl.link.stats.chunks_received if dest.ctrl.link else None} <= {n1 + 25}")
    assert wait_for(lambda: src.ctrl.link.stats.chunks_received > 20, timeout=5)
    assert dest.ctrl.session_id == sid == src.ctrl.session_id
    for p in (dest, src):
        assert p.ctrl.channel.stats.auth_failures == 0 and p.ctrl.channel.stats.seq_rejects == 0
    dest.shutdown(); src.shutdown()
    assert wait_for(no_worker_threads, timeout=5)


def test_gt13_metrics_recording_from_endpoint_and_relay_pages(qapp, tmp_path):
    """GT-13 — "Record metrics" on an endpoint page and on the relay page writes per-second CSVs

    Expected: during about 2.5 s of audio both CSVs get >= 2 rows; the endpoint CSV has CPU, memory and
    frame/auth columns with frames_rx increasing; the relay CSV has per-direction frame counts; the window
    title shows the build; stopping the relay also stops its recording; no secrets appear in either CSV"""
    dest = EndpointPage("destination")
    key = str(tmp_path / "lab.svkey")
    dest.create_bundle_path(key)
    dest.spin_bind.setValue(0); dest.do_listen()
    assert wait_for(lambda: dest.ctrl.listen_address is not None)
    relay = RelayPage()
    relay.spin_listen.setValue(0); relay.spin_dest.setValue(dest.ctrl.listen_address[1])
    assert relay.start_relay()
    src = EndpointPage("source")
    src.load_bundle_path(key)
    src.spin_remote.setValue(relay.ctrl.relay.listen_port)
    connect_and_wait(dest, src)
    m_dest, m_relay = tmp_path / "dest.csv", tmp_path / "relay.csv"
    dest.record_metrics_path(str(m_dest))
    relay.record_metrics_path(str(m_relay))
    assert dest.btn_metrics.isChecked() and relay.ctrl.metrics_active
    assert dest.start_audio() and src.start_audio()
    run_loop(2500)
    dest.record_metrics_path(None)
    relay.stop_relay()
    assert not relay.ctrl.metrics_active and not relay.btn_metrics.isChecked()
    import csv
    d_rows = list(csv.DictReader(open(m_dest, encoding="utf-8")))
    r_rows = list(csv.DictReader(open(m_relay, encoding="utf-8")))
    assert len(d_rows) >= 2 and len(r_rows) >= 2
    assert {"cpu_pct_one_core", "rss_mb", "frames_rx", "auth_failures", "seq_gaps"} <= set(d_rows[0])
    assert int(d_rows[-1]["frames_rx"]) > int(d_rows[0]["frames_rx"])
    assert {"frames_s2d", "frames_d2s", "bitrate_s2d_bps"} <= set(r_rows[0]) and int(r_rows[-1]["frames_s2d"]) > 0
    text = m_dest.read_text(encoding="utf-8") + m_relay.read_text(encoding="utf-8")
    assert load_bundle(key).master_key.hex() not in text.lower()
    w = MainWindow()
    assert version_string() in w.windowTitle()
    w.close()
    for p in (src, dest):
        p.shutdown()
    relay.shutdown()


def test_gt09_log_sanitizer():
    """GT-09 — Log sanitizer masks long hex/base64 secrets

    Expected: Key hex and base64 replaced by [redacted] (2x); short ids kept"""
    key_hex, key_b64 = "ab" * 32, base64.b64encode(bytes(range(32))).decode()
    out = sanitize(f"key {key_hex} b64 {key_b64} session c3c28609e601d406 ok")
    assert key_hex not in out and key_b64 not in out and out.count("[redacted]") == 2
    assert "c3c28609e601d406" in out  # short public ids stay readable

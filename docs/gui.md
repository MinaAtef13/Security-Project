# SecureVoice Desktop GUI (Phase 6)

One application, three roles:
- **Source** and **Destination** are endpoints. Both send and receive audio.
- **Lab relay** is a keyless MITM simulation.

The GUI is built with PySide6 (`PySide6-Essentials 6.12.0`) on a controller core that does not depend on Qt (`app/controller.py`).

## Start

Run from the project folder:

```powershell
.\.venv\Scripts\python.exe tools\run_gui.py                     # role picker
.\.venv\Scripts\python.exe tools\run_gui.py --role destination  # open a role directly; add --lan for LAN lab mode, --dark/--light
```

**Localhost demo** (one laptop, three windows):
1. Start the **Destination** and click *Listen* (127.0.0.1:50020).
2. Optional: start the **Lab relay** and click *Start relay* (listens on 50021, forwards to 50020).
3. Start the **Source** and click *Connect*, to 50021 through the relay or to 50020 directly.

Both endpoints must load the **same key bundle**. Create it on one endpoint with *Create new…*, then use *Load bundle…* on the other.

**LAN lab** (two or three laptops):
1. In LAN lab mode, choose this laptop's lab interface. The app binds to that interface, never 0.0.0.0.
2. Copy the displayed firewall command and run it once in an administrator PowerShell on each listening laptop.
3. Use *Test connection* before connecting.
4. Copy the `.svkey` file by USB to the two endpoints only. The relay laptop never gets it.

## Role flows

| Role | Flow |
|---|---|
| Destination | Load or create the bundle → *Listen* → Listening → Handshaking → **Secure session** (key confirmation passed) → choose input and output → *Start audio* → mute or volume as needed → *Stop audio* (sends end-of-stream; the session stays open) → *Disconnect* (BYE) |
| Source | The same, but *Connect* to the Destination, or to the relay for MITM experiments |
| Lab relay | Set the listen address and the Destination address → *Start relay* → waits for a Source and checks that its first frame is a SecureVoice HELLO → connects to the Destination → passive view → choose scenario and parameters → *Arm scenario* → events are listed with timestamps → *Stop relay* |

**TCP role vs. crypto role.** Which side runs *Listen* or *Connect* is independent of the crypto role (Source or Destination). Audio flows in both directions once the session is confirmed. If both endpoints choose the same crypto role, setup fails with "Both endpoints chose the same role…".

## Endpoint screen

| Area | Contents |
|---|---|
| Connection | Mode, bind and remote IPs and ports, Listen / Connect / Disconnect or Cancel, Test connection, firewall command, startup hint, inline validation |
| Key bundle | File name, validity and fingerprint; Load, Create, and "Show educational parameters" (the Affine and Playfair values, shown only on request and never logged). The AES key is never shown |
| Encryption | Chips for L0 → Affine mod 25 → Playfair 5×5 → AES-256-GCM, active only once the session is confirmed. A **separate AES authentication badge** shows "verified · N failed frames dropped". Also the key-confirmation status and the session id |
| Audio | Input: microphone (device list), WAV fixture or synthetic. Output: speakers (device list), WAV file or discard. Start/Stop, mute input, mute playback, volume (0–150 %, software gain with clipping), outgoing and incoming waveforms (per-chunk peak on a dB scale) |
| Counters | RTT, frames tx/rx, bitrate tx, auth failures, replays rejected, seq gaps, playback underruns, mic overruns, classical encode/decode time, latency (localhost only; laptop clocks are not synchronised) |
| Alerts, log | Alerts come from counter changes and close reasons. The log is sanitised (long hex or base64 strings are masked) and shows **only this endpoint's own records**. *Export log* and *Export evidence* (link-health JSON) are available. Phase 8: *Record metrics…* writes one CSV row per second (CPU, working set, frames, gaps, drops, auth failures, RTT, speaker underruns; no audio, no keys); the relay screen has the same button (per-direction frames and bitrate). The window title shows the version and build ID, which must match on every laptop |

**Audio defaults depend on the mode:**
- **Localhost:** synthetic input, output discarded. This avoids acoustic feedback when both endpoints share one laptop.
- **LAN:** microphone and speakers.

**Audio arriving before you press *Start audio* is discarded, not buffered.** The peer is never blocked meanwhile.

## Relay screen (option B: the relay core from the Phase 5 design)

The scope banner is always visible.

**What the relay screen shows** (only what the relay can see):
- the state of both links and the peer addresses;
- public handshake metadata (suite, rate, chunk size, salts);
- the number of rejected non-SecureVoice clients;
- counters: frames each way, typical frame size, rate, ciphertext entropy and chi-square (with a tooltip noting that entropy alone does not prove security);
- a read-only table of the latest frames: time, direction, type, seq, bytes, relay action, and the first 16 ciphertext bytes;
- the relay's own actions, in its event list.

**What it does not show:** receiver outcomes (rejected frames, blocked replays, closed links). The relay cannot observe them, so the screen points to the endpoint screens.

**Scenarios** AC-0 to AC-10 are selected by audio-frame index, with direction, count, delay and seed. A newly armed scenario counts audio frames from the moment it is armed.

## Threading and lifecycle

**Who does what**
- Blocking work runs in worker threads in the controller: listen/accept, connect with retries, handshake, opening audio devices, joining threads.
- Results reach the UI through Qt signals delivered to the main thread. Widgets are only touched on the main thread.
- Statistics are polled every 200 ms (300 ms for the relay).

**Closing**
- Closing a window or using *Change role* runs the page's `shutdown()`: BYE, stop audio, join workers (4 s), finalise WAV files.
- The real app was verified to exit with code 0, both when idle and mid-call.

**Two findings worth knowing**
- `QTest.qWait()` starves Python worker threads: about 14 instead of 50 frames/s were measured. Tests and the screenshot tool therefore use a real `QEventLoop`, and test GT-10 guards the 50 frames/s rate.
- The relay table originally used `ResizeToContents`. That could make Qt re-lay-out the table forever and freeze the window (seen in 3 of 6 screenshot runs). Columns now have fixed widths, table items are reused, and the table is not redrawn when nothing changed. After the fix, 5 of 5 runs completed.

## Screenshots (real application)

Captured by `tools/gui_screenshots.py` with real windows on Windows. All three roles run in **one process on localhost** (Destination 50020, relay 50021). The relay ran AC-1 (3 bit flips) and then AC-3 (2 replays). A throwaway key bundle was deleted afterwards.

| File | Shows |
|---|---|
| `docs/screenshots/01_role_picker.png` | Role picker with mode choice and startup order |
| `docs/screenshots/02_destination_window.png`, `03_destination_full_page.png` | Destination in a secure session: 3 auth failures, 3 seq gaps, 2 replays rejected, with matching alerts |
| `docs/screenshots/04_lab_relay_window.png`, `05_lab_relay_full_page.png` | Relay: links, counters (2612 B frames, about 52/s, entropy 8.000 bit/B), passive table, scenario controls, events |
| `docs/screenshots/06_source_full_page.png` | Source: 0 failures, its own log only |
| `docs/screenshots/07_destination_after_disconnect.png` | Destination after the Source disconnected ("peer disconnected") |

## Known limitations

- Screenshots and GUI tests run all roles in one process on localhost. A real deployment runs one role per laptop.
- The waveform shows per-chunk peak levels, not individual samples. Synthetic multitone input therefore draws flat blocks.
- There is no automatic reconnect: after a fatal disruption the endpoint stops safely with a reason, and you reconnect by hand.
- The log line includes an internal logger name, for example `securevoice.endpoint.source.<id>`.

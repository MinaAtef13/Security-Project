# CS401 SecureVoice

This is an educational system for encrypted, bidirectional voice communication, with a controlled man-in-the-middle (MITM) lab.

Every voice frame passes through four layers (approved v2 design):

    PCM → L0 encoding (4 letters/byte, 25-letter alphabet) → L1 Affine (Z25) → L2 Playfair 5×5 (aligned pairs, no fillers) → L3 AES-256-GCM

> **Modern protection comes only from AES-256-GCM.** Affine and Playfair are educational layers.
> The design is in [docs/architecture.md](docs/architecture.md) and [docs/crypto_models.md](docs/crypto_models.md).

> **Affine and Playfair are classical, educational layers. They are not security controls.**
> Confidentiality and integrity come from AES-256-GCM. The MITM relay never holds endpoint keys.

**Status:** Phases 2–4 and 6–8 are implemented and tested on localhost:
- audio;
- TCP networking;
- Affine25 → Playfair5 → AES-256-GCM;
- the PySide6 desktop GUI, including a keyless lab relay;
- comprehensive automated testing. The report is in [docs/test_report.md](docs/test_report.md);
- Phase 8: performance measurements on localhost ([docs/performance_results.md](docs/performance_results.md), with methods in [docs/performance.md](docs/performance.md)), an offline Windows release package ([docs/deployment.md](docs/deployment.md)) and the physical lab procedure ([docs/lab_procedure.md](docs/lab_procedure.md)).

- Phase 9: the IEEE conference paper ([paper/main.pdf](paper/main.pdf), Overleaf zip in `paper/`), the 10-slide deck ([slides/SecureVoice_CS401.pptx](slides/SecureVoice_CS401.pptx)), the [demo script](docs/demo_script.md), the [Q&A](docs/viva_qa.md) and the [rubric checklist](docs/rubric_checklist.md).

**Still pending:**
- the physical 3-laptop acceptance test, which is **NOT RUN** until the team supplies evidence;
- the student names and e-mails, and the confirmed discussion date. These appear as PENDING in the paper and the slides.

See [PROJECT_STATUS.md](PROJECT_STATUS.md), [docs/gui.md](docs/gui.md) and [docs/crypto_models.md](docs/crypto_models.md).

## Start the app

```powershell
.\.venv\Scripts\python.exe tools\run_gui.py
```

On localhost, open one window per role in this order:
1. Destination, then **Listen**.
2. Optional: Lab relay, then **Start relay**.
3. Source, then **Connect**.

Both endpoints load the same key bundle (*Create new…* on one, *Load bundle…* on the other). Screenshots of the real app are in [docs/screenshots/](docs/screenshots/).

## Requirements

- Windows 10 or 11, 64-bit.
- Python **3.12** (tested with 3.12.10), 64-bit, installed from python.org. The Microsoft Store alias does not work.
- No internet access is needed at runtime.

## Setup (this machine)

```powershell
cd C:\Users\ASUS\Projects\SecureVoice
& "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe" -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

## Run the tests and demos

```powershell
.\.venv\Scripts\python.exe tools\run_test_report.py     # full suite incl. slow real-time tests + 3x timing reruns -> docs\test_report.md
.\.venv\Scripts\python.exe -m pytest -v                 # offline; hardware and slow (~1 min real-time) tests deselected
.\.venv\Scripts\python.exe tools\experiments\run_all_localhost.py   # Phase 8 measurements -> results\localhost\, docs\performance_results.md
.\.venv\Scripts\python.exe tools\package_release.py     # offline release package -> dist\ (refuses if a .svkey is present)
.\.venv\Scripts\python.exe tools\diagnose.py --verify   # environment, build id, audio, network profile, firewall, keys
.\.venv\Scripts\python.exe -m pytest -m hardware -v -s  # opens mic ~1 s (discarded) + quiet tone
.\.venv\Scripts\python.exe tools\audio_demo.py list-devices
.\.venv\Scripts\python.exe tools\audio_demo.py make-fixtures
.\.venv\Scripts\python.exe tools\audio_demo.py play-wav recordings\fixtures\chirp_5s.wav
.\.venv\Scripts\python.exe tools\bench_crypto.py        # per-stage crypto overhead/timing
.\.venv\Scripts\python.exe tools\keygen.py new keys\lab.svkey   # key bundle: copy by USB to the 2 endpoints only
```

Audio module details and the full list of demo commands are in [docs/audio.md](docs/audio.md).

Network demo (two terminals): the local commands and the two-laptop LAN steps are in [docs/network.md](docs/network.md).

> Normal network audio needs `--key-file`, which turns on encryption.
> The Phase 3 plaintext codec is still available as a **test harness only**. It needs explicit flags, works on localhost or a private LAN only, accepts test fixtures only (never the microphone), and is refused on a secure channel.

## Layout

| Path | Purpose |
|---|---|
| `docs/architecture.md` | Approved architecture, diagrams, contracts, milestones |
| `src/securevoice/crypto/codec25.py` | L0: byte → 4 letters (25-letter alphabet, no J) |
| `src/securevoice/crypto/affine25.py` | L1: Affine over Z25 (educational) |
| `src/securevoice/crypto/playfair5.py` | L2: 5×5 Playfair on aligned pairs, no fillers (educational) |
| `src/securevoice/crypto/aead.py`, `protector.py` | L3: AES-256-GCM (pyca `AESGCM`), frame protector |
| `src/securevoice/crypto/keys.py` | Key bundle (`.svkey`), HKDF session/direction keys |
| `src/securevoice/crypto/classical_codec.py` | L0 + L1 + L2 audio codec with frame bounds |
| `src/securevoice/app/secure_session.py` | Secure handshake with AES-authenticated key confirmation |
| `tools/keygen.py`, `tools/bench_crypto.py` | Key bundle tool, crypto benchmark |
| `tests/unit/crypto/`, `tests/vectors/nist/` | Crypto tests CR-01…09, official NIST GCM vectors |
| `src/securevoice/audio/` | Phase 2 audio module: capture, playback, buffers, WAV, synthetic signals, duplex |
| `tools/audio_demo.py` | Audio demo and manual verification tool |
| `src/securevoice/protocol/`, `src/securevoice/net/` | Phase 3: header, framing, TCP connection, listener/connect, message channel, handshake hook |
| `src/securevoice/app/voice_link.py` | Full-duplex audio over the channel through a `PayloadCodec` |
| `src/securevoice/testing/` | Test-harness-only plaintext codec |
| `tools/net_demo.py` | Headless network demo (listen/connect, ping-only) |
| `tests/unit/net/`, `tests/integration/` | Network tests NT-01…NT-16; integration tests IT-01…IT-07 (IT-06/07: three OS processes), SEC-01…SEC-15 |
| `tests/unit/` | Unit tests: `audio/` (AU-01…AU-15), `net/` (NT-01…NT-16), `crypto/` (CR-01…CR-09) |
| `tools/run_test_report.py`, `tests/report_plugin.py`, `tests/conftest.py` | Test report generator, pytest report plugin, hang watchdog |
| `tests/manual_tests.json` | Manual and physical tests MT-01…MT-08 (status set by hand from real evidence only) |
| `docs/test_report.md` | Generated test report (ID, description, expected, actual, status, time; requirement coverage) |
| `src/securevoice/perf/`, `src/securevoice/version.py` | Phase 8: CPU/memory sampling, statistics, timestamp taps, latency analysis; build id (checked in the handshake) |
| `tools/experiments/` | Phase 8 experiments (benchmark, detection rates, latency, 3-process rehearsal) and the report/chart generator |
| `tools/package_release.py`, `deploy/` | Offline release package, installer with preflight, role launchers, firewall scripts |
| `tools/diagnose.py`, `tools/lan_check.py`, `tools/redact_evidence.py` | Lab diagnostics, LAN path check, evidence redaction |
| `results/localhost/`, `results/physical/` | Measurement CSVs + meta.json (physical: only from supplied evidence) |
| `docs/performance.md`, `docs/performance_results.md`, `docs/deployment.md`, `docs/lab_procedure.md` | Methods, generated results, deployment, physical lab procedure |
| `tests/hardware/` | Hardware smoke tests (`-m hardware`) |
| `src/securevoice/gui/`, `src/securevoice/app/controller.py` | Phase 6 PySide6 GUI over a Qt-free controller core |
| `src/securevoice/lab/` | Keyless lab relay: scope controls, passive observer, fault scenarios AC-0…AC-10 |
| `tools/run_gui.py`, `tools/lab_relay.py`, `tools/gui_screenshots.py` | Start the GUI; relay command line; real-screenshot capture |
| `tests/gui/`, `tests/integration/test_lab_relay.py` | GUI tests GT-01…GT-12 (offscreen), relay tests RL/AT |
| `docs/crypto_models.md` | Encryption and decryption math for every layer |
| `docs/references.md` | References with verification status |

## Security and data rules

- **Keys are never sent over the network.** Copy the master key file (`*.svkey`) to the Source and Destination laptops only, never to the MITM laptop.
- **What git ignores.** Key files, `.wav` recordings, captures and lab output are all git-ignored.
- **No secrets in logs or object representations.** Secret-holding objects print as `<redacted>`.

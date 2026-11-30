# PROJECT_STATUS: CS401 SecureVoice

**Last updated:** 2026-11-30

| Phase | Status |
|---|---|
| 1 Research and architecture | Approved and documented |
| 2 Audio | Implemented and tested. The user's by-ear checks are pending, and the mic level issue is open. |
| 3 TCP network | Implemented and tested on localhost. The two-laptop LAN test has **NOT** been run. |
| 4 Three-layer cryptography | Implemented and tested on localhost, including a live encrypted two-process run. The two-laptop encrypted test has **NOT** been run. |
| 5 MITM and cryptanalysis | Designed, but the user's approval was never given. **Relay core built in Phase 6 (option B).** Still pending: cryptanalysis workbench (CA-1…CA-8), per-layer statistics (PA-2), charts, experiment report. |
| 6 GUI | Implemented and tested headlessly (`docs/gui.md`). Real screenshots captured and reviewed. The user's hands-on check and the LAN GUI run are pending. |
| 7 Comprehensive software testing | **Approved by the user (2026-11-30).** Automated suite implemented and run: **200 passed, 0 failed, 0 skipped, 3 hardware NOT RUN**; report in `docs/test_report.md`. Manual/physical tests MT-01…MT-08 **NOT RUN**. |
| 8 Performance evaluation and real-environment acceptance | **Approved by the user (2026-11-30)** for the localhost and packaging work. **Localhost part implemented and measured** (`docs/performance_results.md`); offline release package built and offline install tested; physical lab procedure written (`docs/lab_procedure.md`). **Physical 3-laptop UAT NOT RUN** (MT-05…MT-14) until the team supplies evidence. |
| 9 Academic documentation and presentation | **Approved by the user (2026-11-30).** IEEE paper (`paper/main.pdf`, 6 pages), 10-slide deck, demo script, Q&A, rubric checklist; references verified; cryptanalysis experiment added. Author identities, the discussion date and physical UAT results are PENDING. |

## 1. Requirements-to-rubric matrix (cryptography track, /20)

| Rubric item (pp. 1–3) | Marks | Deliverable | Phase | Status |
|---|---|---|---|---|
| Related articles | 1 | `docs/references.md` v3 | 1, 9 | **Verified (Phase 9):** 9 academic + 6 standards; all DOIs checked at Crossref; RFCs, NIST SP 800-38D / FIPS 197, USENIX, IACR ePrint and ITU summaries read. Textbook T1 NOT CITED (ISBN unverified). |
| Cryptography models ("combination of three algorithms") | 2 | `docs/crypto_models.md` v2 + code | 1, 4 | **Implemented.** Models, worked vectors, overhead measured. |
| GUI | 2 | PySide6 GUI: Source, Destination, Lab relay | 6, 8 | **Implemented.** GT-01…GT-13 pass; real screenshots in `docs/screenshots/` |
| Unit tests (≥5 cases) | 1 | AU, NT, CR, PF tests; report `docs/test_report.md` | 2–4, 7–8 | **PASS** (159 unit tests) |
| Integration tests | 2 | IT-01…09, SEC-01…16, RL, AT, PK, DG, LC, RD, CA | 3–9 | **PASS** on localhost (52 tests) |
| UAT: 3 laptops, ~1 min of voice, two directions | 1 | `docs/lab_procedure.md`, release package, MT-05…MT-14 | 8 | **Procedure, package and tools ready; physical run NOT RUN.** Localhost rehearsal of the exact 3-role topology (60 s both ways) passes (IT-08). |
| Passive MITM | 2 | Relay observer (sizes, entropy, metadata) + CA-1/CA-5 classical-vs-GCM statistics | 6, 8, 9 | **Done on localhost** (paper §VIII-A/B, slide 5–6). Physical observation PENDING. |
| Active MITM | 4 | 11 relay scenarios × 20 seeds + brute-force / known-plaintext / statistical attacks on the classical layers | 6, 8, 9 | **Done on localhost:** all manipulations detected, 240/240 safe; classical codebook recovered. Physical demonstration PENDING. |
| PowerPoint, 5–10 slides | 2 | `slides/SecureVoice_CS401.pptx` (10 slides, native charts, animations) | 9 | **Built.** Author names/e-mails and physical results PENDING. |
| IEEE documentation | 2 | `paper/main.pdf` (IEEEtran conference, 6 pages) + Overleaf zip | 9 | **Built.** Author block, city and physical results PENDING. |
| Submission timing | 1 | Submit 2 days before discussion | 9 | **Discussion date unknown: confirm with the instructor** (course sheet: weeks 10–13). |

**Course requirement vs. our choice.** The rubric does not prescribe:
- the layer order;
- AES-GCM as the AES mode;
- the 25-letter encoding and the Z25 Affine adaptation;
- key management, framing, the relay design or the audio format.

These are our engineering choices; see `docs/architecture.md` §1.

## 2. Decisions

| ID | Decision |
|---|---|
| E1 | **Encoding.** Σ25 = ABCDEFGHIKLMNOPQRSTUVWXYZ. Each nibble becomes `ABCD[n//4]` + `EFGH[n%4]`, so each byte becomes 4 letters. |
| E2 | **Affine.** Over Z25 with gcd(a, 25) = 1 and 0 ≤ b < 25. Key policy rejects a = 1. |
| E3 | **Playfair.** Standard 5×5 Playfair on aligned pairs, with no fillers. A pair of identical letters is rejected. |
| E4 | **AES-256-GCM** via pyca `AESGCM`. IV = direction prefix(4) ‖ seq(8). 128-bit tag. AAD = header ‖ transcript hash. |
| E5 | **Key bundle.** One file per lab (`.svkey`), copied by USB to the two endpoints only. It holds an independent 256-bit AES master key plus classical parameters per direction. HKDF-SHA256 derives the session and direction keys from both endpoints' salts, the session id and the transcript hash. **No forward secrecy** (documented). |
| E6 | **Framing.** TCP with a length prefix; body ≤ 8192 B. In secure mode the replay check runs **after** authentication. |
| E7 | **Audio defaults.** 16 kHz, mono, int16, 20 ms chunks, continuous (no silence suppression). |
| E8 | **Threading.** Threads, with the GUI on a Qt-free core. |
| E9 | **Phase order** (as reordered by the user): 2 audio → 3 network → 4 crypto → 5 relay + 3-process test → 6 GUI → 7 MITM lab → 8 distribution/UAT → 9 paper/slides. |
| E10 | **Audio host API.** WASAPI with auto_convert, then MME, then DirectSound. |
| E11 | **Audio buffers.** Capture queue of 10 chunks. Playback prefills 3 chunks, holds at most 10, and plays silence on underrun. |
| E12 | **Transport.** One TCP connection per link. Reader and writer threads. Send queue 64 / receive queue 256. 5 s idle timeout with a 1 s PING. Connection retries back off. Graceful close sends BYE. |
| E13 | **Plaintext codec is a test harness only.** It needs explicit opt-in, works on loopback (or a private LAN with the lab flag), accepts fixtures only and never the microphone, and is refused on a secure channel. |
| E14 | **Secure channel.** Everything after HELLO/HELLO_ACK is sealed, including PING, PONG and BYE. An AES-authenticated CONFIRM checks both the AES key and the classical parameters before any audio. More than 50 authentication failures in 5 s aborts the link. |
| E15 | **Control traffic never evicts audio.** PING and PONG use a short blocking send, not drop_oldest. This fixes a defect found in Phase 4. |
| E16 | **Lab relay scope.** Keyless; imports no crypto. Listen and destination addresses must be explicit IPv4 loopback, private or link-local (0.0.0.0 and public addresses are refused). The first frame must be a SecureVoice HELLO, or the client is closed without contacting the Destination. Scenarios are chosen by audio-frame index with a fixed seed. Receiver outcomes are judged from endpoint evidence only. |
| E17 | **GUI.** PySide6-Essentials 6.12.0 over the Qt-free `app/controller.py`. Worker threads plus Qt signals; widgets on the main thread only. Localhost (127.0.0.1) is the default; LAN mode binds a selected interface. |
| E18 | **GUI audio defaults by mode.** Localhost: synthetic input, output discarded (no feedback on one laptop). LAN: microphone and speakers. Audio arriving before *Start audio* is discarded, not buffered. |
| E19 | **Endpoint log evidence.** Each endpoint's log view shows only its own controller's records; long hex and base64 strings are masked. The relay screen shows only relay-visible data. |
| E20 | **Deployment (Phase 8, D1).** Offline release = pinned wheelhouse + venv install (`tools/package_release.py`, `deploy/install.cmd`); no PyInstaller. The build refuses to package any `.svkey`; `SHA256SUMS.txt` + `BUILD.json`; the install folder must be ≤ 80 characters (PySide6 path depth vs Windows MAX_PATH) unless long paths are enabled. |
| E21 | **Version lock (D4).** `build` = version + 12-hex content hash of `src/securevoice` is exchanged in HELLO/HELLO_ACK (covered by the transcript hash); a different build is refused ("software build mismatch"). Shown in window titles and CLI output. |
| E22 | **Measurement rules (D3, Phase 8).** CPU/memory via stdlib ctypes (no psutil). Latency only with single-clock methods (L1 same machine, L2 echo with durations, L3 acoustic); never subtracting timestamps from two laptops. Benchmark baselines (plaintext, AES-only) exist only as harnesses; the application always uses all three layers. Tables/charts are generated from CSVs only. Matplotlib is an analysis-laptop dependency (`requirements-analysis.txt`), not in the lab package. |
| E23 | **Relay onward connection (D5).** The relay connects to the Destination when a valid Source HELLO arrives (unchanged). LAN paths are checked beforehand with `tools/lan_check.py`, because a probe against a live Destination would be taken as its session. |

**Superseded and removed in Phase 4.** The v1 crypto prototype (6×6 Playfair, Affine mod 26, '0' filler), its 51 tests and `tools/bench_pipeline.py`.

## 3. Completed phases

### Phase 1: research and architecture

Delivered `docs/architecture.md`, `docs/crypto_models.md` and `docs/references.md`.

### Phase 2: audio (`docs/audio.md`)

- Code: `src/securevoice/audio/` and `tools/audio_demo.py`.
- Dependencies pinned: sounddevice 0.5.6, numpy 2.5.5.
- Tests: `tests/unit/audio/` and `tests/hardware/`.

### Phase 3: TCP network (`docs/network.md`)

- Code: `protocol/`, `net/`, `app/voice_link.py`, `testing/insecure_plaintext.py` and `tools/net_demo.py`.
- Tests: NT-01…12, IT-01…03.

### Phase 4: three-layer cryptography (implemented 2026-11-29)

**New code**
- `crypto/codec25.py`: L0 encoding.
- `crypto/affine25.py`: L1, with the modular inverse and a known-plaintext solver.
- `crypto/playfair5.py`: L2.
- `crypto/aead.py`: L3 using `AESGCM`.
- `crypto/keys.py`: the key bundle, validation and HKDF.
- `crypto/classical_codec.py`: L0 + L1 + L2 as the audio codec, with frame-size bounds.
- `crypto/protector.py`: the GCM `FrameProtector`.
- `app/secure_session.py`: `SecureHandshake` with the AES-authenticated CONFIRM.
- `tools/keygen.py`: creates key bundles.
- `tools/bench_crypto.py`: the benchmark.

**Changed code**
- `protocol/codec.py`: adds the `FrameProtector` interface.
- `net/channel.py`: secure mode, verification before the replay check, holding early frames, the authentication-failure limit, and the PING/PONG fix.
- `net/connection.py`: adds `abort(reason)`.
- `app/voice_link.py`: refuses classical-only operation and refuses the insecure codec on a secure channel.
- `tools/net_demo.py`: encrypted by default with `--key-file`; adds `--source-mic`.

**Test material**
- Official NIST CAVP GCM vectors in `tests/vectors/nist/`, unmodified (2 files, about 6.2 MB). Their provenance, sizes and SHA-256 hashes are in the README there.
- `tests/netutil.FrameProxy`: a test-only MITM forwarder.

**Docs:** `docs/crypto_models.md` (rewritten from the implemented design), and `docs/network.md` gains a secure-mode section.

### Phase 6: desktop GUI plus keyless lab relay core (implemented 2026-11-30)

**Approved scope:** option B, plus the PySide6 download. The relay core comes from the Phase 5 design; the cryptanalysis workbench is not part of this phase.

**New code**
- `src/securevoice/lab/{relay,attacks,observer}.py`: the keyless relay, scenarios AC-0…AC-10, and the passive observer.
- `src/securevoice/app/controller.py`: `EndpointController` and `RelayController`, level taps, software gain, `NullSink`, and actionable error messages.
- `src/securevoice/app/netinfo.py`: interface discovery and the TCP probe.
- `src/securevoice/app/logsanitize.py`: the log sanitiser.
- `src/securevoice/gui/`: theme, widgets, `endpoint_page`, `relay_page`, `main_window` and `app`.
- Tools: `tools/run_gui.py`, `tools/lab_relay.py` (CLI) and `tools/gui_screenshots.py`.

**Changed code**
- `voice_link.py`: encode/decode timing, latency, and end-of-stream on stop.
- `net/connection.py`: `inject_raw` (lab only), and the fix for joining a thread that hasn't started.
- `protocol/framing.py`: frames that arrived intact before a corrupt length prefix are kept.

**Dependency:** PySide6-Essentials 6.12.0 and shiboken6 6.12.0 (82.2 MB + 1.3 MB), pinned.

**Tests:** `tests/gui/` (GT-01…GT-10), `tests/integration/test_lab_relay.py` (RL-01…04, AT-00…10), and `tests/labutil.py`.

**Docs:** `docs/gui.md`, plus 7 real screenshots in `docs/screenshots/`.

### Phase 7: comprehensive software testing (implemented 2026-11-30)

**Infrastructure (no new dependencies)**
- `tests/conftest.py`: per-test hang watchdog with stdlib `faulthandler`. It defaults to 120 s (`SV_TEST_TIMEOUT`); on a hang it dumps every thread's stack and aborts the run.
- `tests/report_plugin.py` and `tools/run_test_report.py` write:
  - `docs/test_report.md`: one row per test with ID, description, expected result, actual result, status and time;
  - `reports/test_report.json` and `reports/junit.xml` (`reports/` is git-ignored).
- The report computes a requirement-to-test coverage table from the actual run.
- `pytest.mark.timing` marks AT-05, AU-13b, IT-02b, GT-06 and GT-10. The report reruns them 3 times in separate processes.
- `tests/manual_tests.json`: manual and physical tests MT-01…MT-08, listed separately, all NOT RUN.

**Test changes**
- Every test function's docstring now has an `ID — description` line and an `Expected:` line (200 rows, unique IDs).
- Unnamed tests renamed: NT-13…NT-16 and AT-00.
- Random test data is seeded in 4 places. Keys stay CSPRNG-generated, because those properties must hold for any key.
- GT-08: a placeholder `assert ... or True` was replaced by a real check that the relay page shows no master key, Playfair keyword or Affine parameters.
- Descriptions corrected so they don't overstate: IT-01 and IT-02 are documented as the plaintext test harness, not the three-layer pipeline.

**New tests (9)**

| ID | What it checks |
|---|---|
| CR-08 | Tag-only, truncated, extended, short and tag-flipped bodies, and a different session context, are rejected |
| CR-09 | The protector enforces the 2³² frames-per-session limit |
| SEC-13 | Nonce uniqueness on the wire: per direction, every sealed frame has a strictly increasing unique seq; S2D and D2S prefixes differ |
| SEC-14 | Cross-session replay: a verbatim replay is rejected by session id; a relabelled copy fails AES-GCM |
| SEC-15 | Interruption mid-stream, then reconnection: new session id, byte-exact audio |
| IT-06 | 3 OS processes (Destination, keyless relay CLI, Source): byte-exact both ways |
| IT-07 | Same 3 processes with AC-1 armed on the relay: the Destination reports 3 auth failures and 3 gaps; only authentic audio is released |
| GT-11 | GUI disconnect, then listen and connect again: a fresh session id |
| GT-12 | GUI stop and restart audio inside one session |

**Defects found in Phase 7:** none in product code. Three test-side issues were corrected: the GT-08 placeholder, and two overstated descriptions (IT-01/IT-02, CR-07a). Also, the one-off docstring script briefly wrote CRLF line endings; these were normalised back to LF.

### Phase 8: performance evaluation and real-environment acceptance (implemented 2026-11-30)

**Approved options:** D1 (wheelhouse plus venv), D2 (downloads: matplotlib, the wheelhouse), D3 (ctypes sampler), D4 (version lock), D5 (lazy relay connect), D6 (slow marker).

**New code**
- `src/securevoice/version.py`: the build ID.
- `src/securevoice/perf/`, all stdlib:
  - `procstats` (CPU and memory);
  - `stats` (percentiles, t-based CI, Wilson);
  - `recorder` (metrics CSV);
  - `taps` (timestamp taps, echo bridge);
  - `latency` (L1/L2/L3 analysis);
  - `envinfo` (`meta.json`).
- `src/securevoice/testing/aes_only.py` (benchmark harness) and `testing/relayrun.py` (shared relay harness; `tests/labutil.py` now uses it).
- `tools/experiments/`: `bench_pipeline`, `detection_rates`, `latency_echo`, `latency_acoustic`, `rehearsal_3proc`, `make_report`, `run_all_localhost`.
- Packaging and lab tools: `tools/package_release.py`, `tools/diagnose.py`, `tools/lan_check.py`, `tools/redact_evidence.py`.
- `deploy/`: `install.cmd`, `preflight.py`, `run_*.cmd`, `selftest.cmd`, `firewall_open.ps1`, `firewall_close.ps1`.
- `requirements-analysis.txt`.

**Changed code**
- `app/secure_session.py`: `build` in HELLO, and the mismatch is refused.
- `app/controller.py`: per-second metrics, build in the snapshot, a mismatch explanation.
- GUI: *Record metrics…* on the endpoint and relay pages; build in the window title.
- `lab/relay.py`: `sessions_ended`, `metrics_row`.
- `lab/observer.py`: shows the public build.
- `tools/net_demo.py`: `BUILD` line, `--metrics-csv`, `--timing-dir`, `--echo`.
- `tools/lab_relay.py`: `--sessions`, `--metrics-csv`, `--evidence-out`, build in the banner.
- `tools/audio_demo.py`: `chirp_60s` and `latency_noise_30s` fixtures.
- `tools/run_test_report.py`: includes the slow tests; Phase 8 coverage rows.
- `pyproject.toml`: version 0.3.0, `slow` marker.

**New tests**

| ID | What it checks |
|---|---|
| PF-01…PF-09 | Measurement support |
| SEC-16 | Build mismatch refused |
| IT-08 | Exact 3-role topology, 60 s real time, both ways |
| IT-09 | Latency method check against a known delay |
| GT-13 | GUI metrics recording |
| PK-01…PK-04 | Package contents, key refusal, offline install, path preflight |
| DG-01 | Diagnostics: no key on the relay |
| LC-01 | LAN check |
| RD-01 | Redaction |

**Docs:** `docs/performance.md` (methods), `docs/performance_results.md` and `docs/figures/` (generated), `docs/deployment.md`, `docs/lab_procedure.md`, and `docs/gui.md` updated.

**Findings during Phase 8**

1. **Windows MAX_PATH (deployment, real).** The offline install failed in a long folder: a PySide6 file is 151 characters inside the wheel, 175 below `.venv\`. The fix is in the new installer, not in product code: `deploy/preflight.py` refuses folders longer than 80 characters unless long paths are enabled. Tests PK-03/PK-04.
2. **Measurement-script rule (my bug, not product).** The first AC-8K detection rule wrongly required the Source not to have finished; the short D2S stream can finish before the kill. The rule was corrected and documented in the script before the reported run.
3. **`wilson()` float residue at 100 %.** The upper bound came out 0.99999… instead of 1; the edges are now exact (PF-02).
4. **Test harness.** The `BUILD` line now printed first by `net_demo` required the two-process tests to read until `LISTENING`.

### Phase 9: academic documentation and presentation (implemented 2026-11-30)

**Approved options:** Q1 (LaTeX + Tectonic compile check), Q2 (python-pptx + PowerPoint finishing), Q3 (cryptanalysis demonstration), Q4 (reference verification), Q5 (PENDING marks now, update after the physical evidence).

**Tools installed for this phase (analysis laptop only, not in the lab package):**
- Tectonic 0.17.0 in `.tools/tectonic/` (git-ignored; it downloads standard LaTeX packages on first compile);
- python-pptx 1.0.2 (+ lxml, XlsxWriter), pinned in `requirements-analysis.txt`.

**Deliverables**

| Deliverable | Content |
|---|---|
| `paper/main.tex` → `paper/main.pdf` | IEEEtran conference template, 6 pages, 15 verified references, 6 figures (TikZ architecture, real screenshots, 4 charts), 5 tables. Every number is a macro from `paper/generated/results_macros.tex`, generated from the CSVs by `tools/experiments/make_paper_assets.py` |
| `paper/SecureVoice_IEEE_overleaf.zip` | Overleaf upload |
| `paper/preview/` | Rendered pages for checking |
| `slides/SecureVoice_CS401.pptx` | 10 slides, 16:9, native charts, security graphics, 62 entrance animations, fade transitions, speaker notes. Built by `slides/build_slides.py` from the same data and finished in PowerPoint by `slides/finish_deck.ps1`; PNG previews in `slides/preview/` |
| `docs/demo_script.md` | Timed demo with decision points and honest fallbacks |
| `docs/viva_qa.md` | 25 questions with short answers |
| `docs/rubric_checklist.md` | Evidence, status and missing items per rubric row |
| `docs/references.md` v3 | Verification register |
| `tools/experiments/classical_cryptanalysis.py` + tests CA-01…CA-04 | The cryptanalysis demonstration |
| `tools/render_pdf.ps1` | Renders PDF pages to PNG with Windows' built-in PDF API |

**Reference verification:**
- all 10 DOIs confirmed at Crossref, including A1, A4 and A7, which were previously unconfirmed;
- RFC 5869, 3711 and 7714 read in full;
- SP 800-38D (§5.2.1, §7.1, §8, §8.2.1, §8.3) and FIPS 197 read from the NIST PDFs;
- Böck et al. and Iwata et al. checked from their abstracts; the G.114 summary read;
- paywalled publisher pages stay META;
- the textbook is not cited (ISBN unverified);
- the "150 ms" G.114 wording is not cited.

**Findings during Phase 9**
1. **Iwata et al.** The corrected GCM bounds are larger (weaker) than first claimed in general, and better only for 96-bit nonces than the general case. The paper is worded accordingly.
2. **SP 800-38D §8.3.** The 2^32-invocation limit does not bind 96-bit deterministic IVs, so our 2^32 session cap is conservative.
3. **Cryptanalysis results are mixed, and reported as such.**
   - Ciphertext-only with a matched (speech) prior recovers 16/16 codebook entries.
   - With a mismatched prior (chirp) it recovers 4/16, but the waveform still correlates 0.55.
   - Known plaintext needs a median of 41 bytes; the worst case is 20 001 bytes when the known part is silence.
4. **Fixed in my own experiment code.** My first mutual-information estimate for AES-GCM (1.05 bits) was small-sample bias from a 65 536-symbol feature. With a like-for-like 16-symbol feature it is 0.0002 bits, against an expected bias of 0.0003.
5. **Fixed in my own generator.** An entropy of 7.99994 was rounded to "8.0000", and a comment had swallowed two macros. Both were caught and fixed before the final build.
6. **Overstatement removed from slide 3.** "Every attack is detected by C" became "Tampering is detected by the endpoints", because a pure delay is not flagged.

## 4. Exact commands (PowerShell, from `C:\Users\ASUS\Projects\SecureVoice`)

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe tools\experiments\classical_cryptanalysis.py --run-id 20261130-phase8   # Phase 9 CA experiment
.\.venv\Scripts\python.exe tools\experiments\make_paper_assets.py   # paper macros, tables, figures from the CSVs
cd paper; ..\.tools\tectonic\tectonic.exe main.tex; cd ..       # compile the IEEE paper -> paper\main.pdf
powershell -ExecutionPolicy Bypass -File tools\render_pdf.ps1 -Pdf paper\main.pdf -OutDir paper\preview
.\.venv\Scripts\python.exe slides\build_slides.py                # deck from the same data
powershell -ExecutionPolicy Bypass -File slides\finish_deck.ps1 # PowerPoint: animations, transitions, slides\preview\*.png
.\.venv\Scripts\python.exe tools\experiments\run_all_localhost.py   # Phase 8 localhost measurements -> results\localhost\<id>, docs\performance_results.md, docs\figures
.\.venv\Scripts\python.exe tools\experiments\make_report.py --run results\localhost\20261130-phase8   # regenerate tables/charts only
.\.venv\Scripts\python.exe tools\package_release.py           # offline release -> dist\SecureVoice-<ver>-<build>\ + .zip
.\.venv\Scripts\python.exe tools\diagnose.py --verify         # lab laptop diagnostics (add --role relay on B)
.\.venv\Scripts\python.exe tools\lan_check.py serve --bind <IP> --port 50020   # then: lan_check.py probe --host <IP> --port 50020
.\.venv\Scripts\python.exe -m pytest -m slow -v               # Phase 8 real-time tests (IT-08 60 s, IT-09, PK-03)
.\.venv\Scripts\python.exe tools\run_test_report.py           # Phase 7: full suite + 3x timing reruns -> docs\test_report.md
.\.venv\Scripts\python.exe tools\run_test_report.py --hardware   # also opens mic/speakers (user present)
.\.venv\Scripts\python.exe -m pytest -m timing -v             # only the timing-sensitive tests
.\.venv\Scripts\python.exe -m pytest tests\integration\test_three_processes.py -v -s   # IT-06/07, 3 OS processes
.\.venv\Scripts\python.exe -m pytest -v                       # offline suite (hardware deselected)
.\.venv\Scripts\python.exe -m pytest tests\unit\crypto\test_aead_nist.py -v -s   # prints NIST case counts
.\.venv\Scripts\python.exe -m pytest -m hardware -v -s        # opens mic ~1 s (discarded) + quiet tone
.\.venv\Scripts\python.exe tools\bench_crypto.py              # per-stage overhead and timing
.\.venv\Scripts\python.exe tools\keygen.py new keys\lab.svkey
.\.venv\Scripts\python.exe tools\keygen.py show keys\lab.svkey
# encrypted localhost demo (two terminals):
.\.venv\Scripts\python.exe tools\net_demo.py listen --host 127.0.0.1 --port 50011 --key-file keys\lab.svkey --source-wav recordings\fixtures\chirp_5s.wav --sink-wav recordings\sec_rx_at_dest.wav --overwrite
.\.venv\Scripts\python.exe tools\net_demo.py connect --host 127.0.0.1 --port 50011 --key-file keys\lab.svkey --source-wav recordings\fixtures\speech_like_60s.wav --sink-wav recordings\sec_rx_at_source.wav --expect-wav recordings\fixtures\chirp_5s.wav --seconds 15 --overwrite
# audio tools (Phase 2): see docs/audio.md; plaintext test harness and LAN steps: docs/network.md
# Phase 6 GUI (one window per role; localhost: Destination -> optional Lab relay -> Source)
.\.venv\Scripts\python.exe tools\run_gui.py
.\.venv\Scripts\python.exe tools\run_gui.py --role destination
.\.venv\Scripts\python.exe tools\run_gui.py --role relay
.\.venv\Scripts\python.exe tools\run_gui.py --role source
.\.venv\Scripts\python.exe tools\lab_relay.py --listen 127.0.0.1:50021 --dest 127.0.0.1:50020 --scenario AC-1 --frame 100 --count 3
.\.venv\Scripts\python.exe tools\gui_screenshots.py          # opens real windows for ~20 s, writes docs\screenshots
```

## 5. Real results (this laptop, Python 3.12.10, Windows 11)

### Current full suite (after Phase 9, 2026-11-30)

`tools\run_test_report.py` gave:
- **224 passed, 0 failed, 0 errors, 0 skipped**; 3 hardware tests NOT RUN; about 214 s; pytest exit 0;
- the timing reruns: 5 tests × 3, all PASS;
- every coverage row PASS, including the new Phase 9 cryptanalysis row (CA-01…04).

The default `pytest -q` gave 221 passed and 6 deselected (3 hardware, 3 slow).

The paper compiles with Tectonic with no errors and no undefined references: 6 pages, with two near-invisible overfull boxes of 0.8 pt. The deck was opened, animated, saved and exported by PowerPoint without a repair prompt. The pptx skill's `validate.py` could not run here because it needs `defusedxml`, which is not installed.

### Earlier full suite (after Phase 8, 2026-11-30)

The report run gave:
- **220 passed, 0 failed, 0 errors, 0 skipped**; 3 hardware tests NOT RUN (deselected);
- about 202 s, including the slow real-time tests IT-08 (60 s), IT-09 and PK-03; pytest exit 0;
- the timing reruns (5 tests × 3): all PASS;
- every coverage row PASS, including the 7 Phase 8 rows.

The report is in `docs/test_report.md`. The default `pytest` excludes the slow and hardware tests.

### Phase 8 localhost measurements (`results/localhost/20261130-phase8/`, build 0.3.0+82d36a4531d3)

The full tables are in `docs/performance_results.md` and the charts in `docs/figures/`, generated from the CSVs. This laptop: Ryzen 9 7940HS, 16 logical cores, 15.2 GB RAM, Windows 11, on AC power, Performance power scheme.

**Processing per 20 ms frame (n = 15 000)**

| Quantity | Mean | p95 |
|---|---|---|
| Full pipeline round trip | 610 µs | 738 µs |
| Encrypt | 263 µs | — |
| Decrypt | 348 µs | — |
| Playfair encrypt / decrypt | 215 / 221 µs | — |
| L0 decode | 104 µs | — |
| AES-GCM seal / open | 6.8 / 2.9 µs | — |

- The full pipeline runs about 33× faster than real time per stream.
- AES-only: 3.46 µs per round trip. Plaintext framing: 3.41 µs.
- The classical layers dominate the cost (pure Python), not AES.

**Throughput and size**
- **TCP over 127.0.0.1, one direction (mean ± SD, n = 5), all byte-exact:**
  - full pipeline: 1324 ± 85 frames/s;
  - AES-only: 12 602 ± 3255 frames/s;
  - plaintext: 14 353 ± 3523 frames/s.
  - Real time needs 50 frames/s.
- **Size:** 640 → 2560 → 2576 → 2612 B on the wire (×4.081), 1044.8 kbit/s per direction. AES-only is 692 B (×1.081).

**Detection (20 seeds per scenario)**
- AC-1, AC-2, AC-3 and AC-4: 60/60 each (95 % Wilson interval 0.940–1.000).
- AC-6: 120/120.
- AC-7, AC-8, AC-8K, AC-9 and AC-10: 20/20 each (0.839–1.000).
- AC-0: 0 false positives over 1600 frames.
- All 240 runs were handled safely.

**Latency on localhost (30 s, relay in the path, 1500/1500 chunks matched)**
- L1 one-way, median 1.49 ms, p95 2.26 ms.
- L2 echo: net RTT median 2.69 ms, so one-way ≈ 1.35 ms.
- Method check: a 300 ms AC-5 delay was measured as +315.2 ms (error 15.2 ms, within the −10…+40 ms test tolerance). A shorter earlier run measured +302 ms.

**Rehearsal: 3 processes, 60 s real time, both directions**

| Scenario | Result at the Destination |
|---|---|
| AC-0 | byte-exact both ways, 0 auth failures / gaps / replays / drops |
| AC-1 | 3 auth failures + 3 gaps |
| AC-3 | 3 replay rejects, audio exact |
| AC-4 | 3 gaps |
| AC-5 | audio exact |
| AC-10 | 1 reject + 1 gap |

- The D2S direction was byte-exact in every scenario, and all three builds were identical.
- **AC-0 resource use:**
  - Source and Destination about 6.5 % of one core on average (peak 28 %), working set about 41 MB;
  - relay 2.2 % of one core, 35 MB;
  - largest gap between received chunks 47 ms, with no loss.

**Offline release:** `dist\SecureVoice-0.3.0-82d36a4531d3.zip`, 101.6 MB, SHA-256 `2127b6a9…5d97`. An offline install from the wheelhouse is tested (PK-03).

### Earlier full suite (after Phase 7, 2026-11-30)

`tools\run_test_report.py` was run 3 times after the last change. Every run gave the same main result:
- **200 passed, 0 failed, 0 errors, 0 skipped.** 3 hardware tests NOT RUN (deselected).
- About 60 s wall time; pytest exit 0.
- Timing reruns (5 tests × 3 runs per report run): all PASS.

The latest run is in `docs/test_report.md`.

| Folder | Passed |
|---|---|
| Unit, audio | 39 |
| Unit, net | 36 |
| Unit, crypto | 75 |
| Integration | 38 (including 2 three-process tests, about 25 s) |
| GUI | 12 |

All 21 requirement rows in the report's coverage table are **PASS**. Hardware tests HW-01…03 were not run in Phase 7: they open the microphone and speakers, so they need the user present (`--hardware`).

### Earlier full suite (after Phase 6, 2026-11-30)

`pytest -q`: **191 passed, 0 failed, 0 skipped**, with 3 hardware tests deselected (about 25 s). **Process exit code 0.**

| Folder | Tests |
|---|---|
| Audio | 39 |
| Net | 36 (including 2 regressions) |
| Crypto | 73 |
| Integration | 33 (14 earlier + 19 relay) |
| GUI | 10 |

Repeat runs:
- Relay and framing tests: 8 runs, 32/32 each time.
- GUI tests: 6 runs, 10/10 each time, exit 0.

### Phase 6 defects found and fixed (all real; none are test-only)

1. **Framing (code).** Intact frames that arrived in the same `recv()` as a corrupt length prefix were discarded (AT-08 intermittently showed 6–8 of 9 chunks instead of 9). They are now delivered before the connection fails. Regression test `test_nt02_intact_frames_before_corrupt_prefix_are_kept`.
2. **Connection (code).** An instant failure in a reader thread tried to join the writer thread before it had started, raising `RuntimeError` (seen as a pytest thread warning). Fixed.
3. **Relay table freeze (code).** `QHeaderView.ResizeToContents` sent Qt into an endless relayout inside `setItem`. The GUI froze at 100% CPU in 3 of 6 screenshot runs; diagnosed from faulthandler stack dumps. Fixed with fixed column widths, reused items and skipping unchanged refreshes. **5/5 runs** then completed (about 19.6 s each).
4. **Harness: `QTest.qWait` starves worker threads.** Measured: 13–16 frames/s received instead of 50 with about 300 send drops. With a real `QEventLoop`: **50.0 frames/s, 0 drops**, both direct and through the relay page. Tests and the screenshot tool now use a real event loop. **GT-10** guards ≥ 45 frames/s and 0 drops with both endpoints plus the relay in one GUI process.
5. **Harness exit crash.** The GUI test process and the screenshot tool exited with `0xC0000409` after passing. Fixed with an orderly Qt teardown (`close`, `deleteLater`, `quit`, `QApplication.shutdown()`). The **real app was checked separately**: exit 0, idle and mid-call, no leftover threads.
6. **Misleading log (GUI).** In one-process demos, an endpoint's log showed relay and peer records. Each endpoint now has its own logger, and GT-05 asserts the separation.
7. **Default audio input.** Starting audio with input "WAV fixture" but no file chosen correctly failed. Defaults are now mode-dependent (E18).

**Test-side corrections (not code bugs):**
- RL-03: `ipaddress` treats TEST-NET 203.0.113.0/24 as private; switched to 1.1.1.1.
- AT-06: the BYE it saw was the *genuine* authenticated BYE; the test now checks that the "fake!" BYE was rejected.
- AT-08K: frames queued at the relay are lost when the links are killed; the test now asserts a prefix of at most 9 chunks.
- GT-02: `isVisible` → `isHidden`.
- GT-04: wait for queued GUI signals; audio before *Start audio* is discarded by design, so the second starter receives an exact tail.

### Phase 6 test cases

| ID | Case | Result |
|---|---|---|
| RL-01 | Relay passthrough: full duplex byte-exact; relay sees 2612 B frames, entropy > 7.9 bit/B, public HELLO metadata; no PCM in its capture | PASS |
| RL-02 | HTTP junk and non-HELLO clients rejected; Destination never contacted | PASS |
| RL-03 | Scope: 0.0.0.0, 8.8.8.8, 1.1.1.1 and hostnames refused; private lab IPs accepted | PASS |
| RL-04 | `lab/` imports no crypto or app modules; the relay CLI has no key option | PASS |
| AT-01/02 | Bit flip or header tamper → 2 auth failures, 2 gaps, audio minus exactly those chunks | PASS |
| AT-03 | Replay → 2 seq rejects, audio byte-exact (no duplicates) | PASS |
| AT-04 | Drop → 2 gaps, **0 auth failures** (loss is not forgery) | PASS |
| AT-05 | Delay 2 × 400 ms → about 0.8 s longer, no loss | PASS |
| AT-06 | Forged huge-seq frame + forged BYE → 2 auth failures, genuine audio intact | PASS |
| AT-07 | HELLO salt tamper → "key confirmation failed" on both, no audio | PASS |
| AT-08 | Corrupt length prefix → Destination FAILED "exceeds limit" after exactly 9 chunks | PASS |
| AT-08K | Relay kills links → both endpoints detect closure; Destination got a prefix of at most 9 chunks | PASS |
| AT-09 | Flood of 60 forged frames → link aborts "too many authentication failures" | PASS |
| AT-10 | Reorder → 1 seq reject, 1 gap, exactly the reordered chunk missing | PASS |
| GT-01 | All role pages build | PASS |
| GT-02 | Inline validation (localhost-only IP, bad IPv4, 0.0.0.0 in LAN) and "no key bundle" banner | PASS |
| GT-03 | Key create, load and corrupt flows; fingerprint shown; master key (base64 and hex) never in any widget or the log; classical parameters never logged | PASS |
| GT-04 | Full encrypted session driven through the GUI with WAV in/out: byte-exact Source→Destination, exact tail Destination→Source; clean disconnect; no worker threads left | PASS |
| GT-05 | Tampering proxy → Destination alerts, auth tile = 2; the Source shows none of it | PASS |
| GT-06 | Event loop never stalls ≥ 100 ms during connect and handshake | PASS |
| GT-07 | Closing the Source window mid-call → Destination "Closed", no worker threads left | PASS |
| GT-08 | Relay page: AC-1 armed → relay events, table rows, entropy tile; Destination auth tile = 2 | PASS |
| GT-09 | Log sanitiser masks 64-hex and base64 keys, keeps the 16-hex session id | PASS |
| GT-10 | Both endpoints + relay in one GUI process: ≥ 45 frames/s each way, 0 send drops, 0 gaps | PASS |

### Real screenshots (`docs/screenshots/`, real windows, one process on localhost)

The run used Destination 50020, Relay 50021 and a throwaway key, with AC-1 (3 flips) then AC-3 (2 replays). Endpoint results for that run:
- **Destination:** 3 auth failures, 3 seq gaps, 2 replays rejected, 747 chunks received.
- **Source:** 0 send drops.

Files `01`–`07` are described in `docs/gui.md`. The images were reviewed after capture.

### Earlier full suite (after Phase 4)

`pytest -q`: **161 passed, 0 failed, 0 skipped**, with 3 hardware tests deselected (11.81 s).

| Folder | Tests |
|---|---|
| Audio unit | 39 |
| Net unit | 35 (including 1 new regression test) |
| Crypto unit | 73 |
| Integration | 14 |

The network and integration tests were re-run **3×**: 49/49 each time.

### Phase 4 first run

On the first run, the new crypto unit and integration tests gave **85 passed, 2 FAILED**. Both were real defects:

1. **SEC-01, audio data loss (code bug from Phase 3).**
   - The audio received at the destination differed from what was sent, starting at byte 56 320.
   - Cause: PING/PONG were sent with `drop_oldest`, which could evict queued **audio** frames when the send queue was full.
   - The Phase 3 plaintext tests had passed by chance.
   - Fixed: control messages now use a short blocking send (E15). Regression test added: `test_channel_control_messages_never_evict_queued_audio`.
2. **IT-05, misleading error message (code bug).**
   - The client reported "link closed during key confirmation" although it had counted an authentication failure.
   - Fixed: authentication failures are now reported before a link closure.

### Phase 4 test cases

| ID | Case study | Result |
|---|---|---|
| CR-01 | L0: alphabet and nibble table; 0x5C→`BFDE`; **all 256 bytes** injective, distinct aligned pairs, exact inverse; random PCM 0…65 536 B with exactly 4× size; malformed (length, J, lowercase, digit, bad pair positions); random 4-letter strings | PASS |
| CR-02 | Affine Z25: 20 multipliers, 500 keys; modular inverse (7⁻¹ = 18) for all a; worked vectors `BFDE`→`LOZG` and `AFFINE`→`DOOKNG`; implementation equals the formula for **all 500 keys × 25 letters**; pair distinctness kept; invalid keys (a ∈ {0, 5, 10, 15, 20, 25, −1}, b ∉ 0..24, a = 1); known-plaintext key recovery | PASS |
| CR-03 | Playfair: Wikipedia vector (pre-split) → `BMODZBXDNABEKUDMUIXMMOUVIF`; MONARCHY AR/MU/HS/EA plus inverses; worked matrix SECUREVOICE, `LOZG`→`MVXK`, row/column wrap and rectangle cases; **bijection on 600 pairs × 20 random matrices**; repeated letters across pairs OK, identical letters within a pair rejected; matrix and keyword validation (J→I) | PASS |
| CR-04 | **NIST CAVP AES-256-GCM** (96-bit IV, 128-bit tag): **375 encryption cases** and **375 decryption cases (191 must-fail)** all as expected; nonce and key-size rules; bit-flip → InvalidTag | PASS |
| CR-05 | Bundle save/load, overwrite refused, fingerprint reveals no key; random bundles valid; classical fingerprint changes with any parameter and is independent of the AES key; 7 corrupt-bundle cases rejected; HKDF deterministic, separate per direction, changes with salt / session id / transcript / master | PASS |
| CR-06 | Full chain 0x5C → `MVXK`; all 256 bytes + random PCM under 10 random bundles; repeated patterns (0x00/0xFF/0x55/0xAA/alternating/tone/silence) with distinct pairs and 4× size; malformed bodies (non-ASCII, odd, J, lowercase, identical pair, forged invalid L0); 2044-byte frame bound; **16-entry codebook collapse demonstrated** | PASS |
| CR-07 | Protector round trip 2560 → 2576 B; changing seq / flags / session / type in the AAD, or flipping a ciphertext bit → InvalidTag; wrong-direction key rejected; the crypto package imports no network, audio, GUI or test harness | PASS |
| SEC-01 | Secure handshake; full-duplex audio byte-exact (5 s up / 3 s down); encrypted PING/PONG; 0 authentication failures | PASS (after fix 1) |
| SEC-02 | Different AES master key → both sides "key confirmation failed"; not confirmed | PASS |
| SEC-03 | Same AES key, different Affine b → both sides "classical parameter mismatch" | PASS |
| SEC-04 | Audio format mismatch (rate) → both sides abort | PASS |
| SEC-05 | Plaintext-harness peer against a secure peer → mismatch on both sides | PASS |
| SEC-06 | **Relay replaces the HELLO salt** → CONFIRM fails on both sides | PASS |
| SEC-07…11 | One MITM run (50 audio frames): ciphertext bit flip, header (AAD) tamper, replay of an authentic frame, forged huge-seq frame, forged plaintext BYE. Results: **4 authentication failures**; **1 seq reject** (the replay); no fake BYE accepted; sink = original minus the 2 tampered chunks; **tampered frames never reached classical decoding** (spy codec) | PASS |
| SEC-12 | Secure channel refuses unprotected AUDIO; VoiceLink refuses classical-only (unconfirmed) and plaintext-on-secure; 48 kHz stereo 20 ms rejected (frame bound) | PASS |
| IT-04 | **Two OS processes, encrypted**, full-duplex WAV, byte-exact on both sides, 0 authentication failures, no "INSECURE" output | PASS |
| IT-05 | Two OS processes with **different key bundles** → both exit 1 with "key confirmation failed", no audio | PASS (after fix 2) |

### Benchmark (`tools/bench_crypto.py`)

60 s of audio at 16 kHz mono, 20 ms frames, 3000 frames, every frame round-tripped exactly.

| Stage | Size | Time per frame |
|---|---|---|
| L0 encoding | ×4.000 | 0.018 ms |
| L1 Affine25 | ×4.000 | 0.016 ms |
| L2 Playfair5 | ×4.000 | 0.185 ms |
| L3 AES-GCM | ×4.025 | 0.004 ms |
| On wire | **×4.081** | — |
| Inverse L3 / L2 / L1 / L0 | — | 0.002 / 0.189 / 0.016 / 0.089 ms |

- Total: **1560 ms of crypto for 60 s of audio, 38× faster than real time**.
- Wire bitrate: **1044.8 kbit/s** per direction, matching the Phase 1 calculation.

### Live encrypted two-process demo

Real-time pacing on localhost, with a fresh `keys\demo.svkey` (fingerprint 8432-D75A-C535-BE8E):

- Both sides: `HANDSHAKE OK`, same session `c3c28609e601d406`, mode AES-256-GCM + Affine25/Playfair5, `confirmed=True`.
- Source sent 15 s of speech-like audio and received the 5 s chirp: **BYTE-EXACT PASS**.
- Destination received 15.00 s, equal to the first 15 s of the fixture.
- 0 authentication failures, 0 seq gaps, 0 drops. 15.3 s elapsed. RTT about 0.9 ms (encrypted PING/PONG).

**Refusal check.** `net_demo connect --source-synth tone` without `--key-file` is refused with exit code 2: "audio needs --key-file (encrypted)".

### Earlier phases (still valid)

**Phase 2**
- 3 hardware smoke tests PASS.
- Mic peak was only **−90 dBFS**; needs a speech check (open issue 1).
- `wav-loopback` of 60 s byte-exact.

**Phase 3**
- Plaintext harness, two processes: byte-exact.
- Ping-only mode: RTT about 0.3 ms.
- First Phase 3 run had 1 test-race failure (NT-06), fixed in the test.

## 6. Manual verification checklist (user)

**Audio (Phase 2)**
1. Run `audio_demo.py play-wav recordings\fixtures\chirp_5s.wav`. You should hear a clean sweep.
2. Run `audio_demo.py record recordings\mic_test.wav --seconds 5 --overwrite` while speaking. The peak should be well above −60 dBFS. If it stays near −90 dBFS, enable microphone access in Windows Privacy settings.

**Encryption (Phase 4)**

3. Run `keygen.py new keys\lab.svkey`, then the two encrypted localhost commands in §4. Expect `HANDSHAKE OK`, `STREAMS COMPLETE`, `BYTE-EXACT ... PASS`, and `auth_failures=0` on both sides.
4. Negative check: create a second bundle (`keygen.py new keys\other.svkey`) and run listen with `lab.svkey` but connect with `other.svkey`. Both sides should print `HANDSHAKE FAILED: key confirmation failed`.
5. Optional live voice, encrypted, **with headphones on the listening side**:
   - `listen ... --key-file keys\lab.svkey --sink-speaker`
   - `connect ... --key-file keys\lab.svkey --source-mic --seconds 20`

**Two laptops**

6. Copy the same `.svkey` to both laptops by USB, never to a third machine. Follow `docs/network.md`, using `--key-file` on both. The firewall rule and `Test-NetConnection` steps are unchanged.

**GUI (Phase 6)**

7. Open three windows: `tools\run_gui.py --role destination`, `--role relay` and `--role source`.
   - **Destination:** *Create new…* → save the key → *Listen*.
   - **Relay:** *Start relay*.
   - **Source:** *Load bundle…* (the same file) → Connect to 50021.
   - Both endpoints should reach **Secure session** with "Key confirmation: passed" and matching fingerprints.
8. Click *Start audio* on both endpoints. Both waveforms should move. The relay should show about 50 frames/s, 2612 B frames and entropy near 8 bit/B.
9. On the relay, arm **AC-1** (frame 100, count 3). The Destination should show 3 auth failures plus an alert; the relay event list shows the 3 flips. Arm **AC-3**: the Destination shows replays rejected.
10. Disconnect the Source. The Destination should show "Session closed: peer disconnected". Close all windows; they should exit without errors.
11. Optional, **with headphones**: in LAN mode on two laptops, set input Microphone and output Speakers, and talk.

**Testing (Phase 7)**

12. Run `tools\run_test_report.py` and open `docs\test_report.md`. Expect:
    - 200 passed;
    - 3 hardware NOT RUN;
    - every coverage row PASS;
    - MT-01…MT-08 listed as NOT RUN.
13. Optional, with you at the laptop: run `tools\run_test_report.py --hardware`. HW-01…03 should then show PASSED or FAILED, not NOT RUN.
14. Physical tests MT-01…MT-14 (`tests/manual_tests.json`):
    - after running one, set its `status` and `evidence` by hand, using real evidence only (exported logs, photos, notes);
    - the report picks the change up on its next run.

**Phase 8**

15. Open `docs\performance_results.md` and the charts in `docs\figures\`. Check that the numbers match the CSVs in `results\localhost\20261130-phase8\`. Optionally rerun the measurements with `tools\experiments\run_all_localhost.py`; expect values within a few percent.
16. Copy `dist\SecureVoice-0.3.0-82d36a4531d3.zip` to a short folder, for example `C:\SV\`. Run `deploy\install.cmd` and `deploy\selftest.cmd`. This simulates a lab laptop on this machine.
17. Follow `docs\lab_procedure.md` on the three laptops: P0 path checks and P1–P7. Hand in the redacted evidence. MT-05…MT-14 stay NOT RUN until then.

## 7. Open issues and questions

1. **Microphone level.** −90 dBFS in HW-01; not verified with speech.
2. **Mouth-to-ear latency** with real devices has not been measured. Planned for Phase 5.
3. **WAV resampling** is linear: fine for speech fixtures only.
4. **Instructor questions:**
   - How much cryptanalysis is expected?
   - Does detection count as "success" for active attacks?
   - Is live streaming acceptable for "voice messages"?
   - Is a pre-shared key file acceptable?
   - Is the Z25 Affine adaptation acceptable?
5. **Logistics:** discussion date; team names, IDs and emails; Overleaf or Word; whether a hotspot is allowed.
6. **Reference gaps:** A1 and A4 DOIs, A7 DOI, S5, a peer-reviewed Affine article, the audio survey, Stallings page numbers. The GCM test vectors are now present (NIST CAVP).
7. **Git:** initialised, no commits, identity not configured. Note: `tests/vectors/nist` (about 6.2 MB) will be tracked; `keys/` is git-ignored.
8. **Other laptops:** their audio drivers may behave differently (Phase 8).
9. **No forward secrecy.** A leaked bundle exposes recorded sessions. Documented; X25519 is future work.
10. **Pre-handshake DoS.** HELLO/HELLO_ACK are not authenticated (by design). A relay can disrupt or abort session setup, but cannot read or forge audio.
11. **Demo key bundle on disk.** `keys\demo.svkey` (lab demo, git-ignored) exists on this laptop. Delete it when no longer needed.
12. **Live audio while dropping.** `drop_oldest` for live audio can still evict a queued control frame (PING/PONG/BYE). That is harmless: an RTT sample is lost or a BYE is replaced by EOF.
13. **Phase 5 remainder partly covered.** Phase 9 added the classical-layer cryptanalysis experiment: codebook collapse, known plaintext, ciphertext-only statistics, Affine brute force and the AES-GCM contrast, with charts. A Playfair-only ciphertext-only attack (simulated annealing, as in Cowan) and the PA-2 per-layer relay statistics were not built. The original Phase 5 design itself was never explicitly approved.
14. **GUI evidence limits.**
    - Screenshots and GUI tests ran all roles in one process on localhost. A GUI run on separate laptops has **NOT** been done.
    - Mouth-to-ear latency with real devices has **NOT** been measured. The "Latency" tile uses header timestamps and is only meaningful on one machine.
15. **No automatic reconnect** after a fatal disruption; the endpoint stops safely and you reconnect by hand.
16. **PySide6 size** (about 84 MB) matters for offline distribution to the other laptops (Phase 8 wheelhouse).
17. **Phase 7 scope.**
    - All automated tests run on one laptop over localhost.
    - The 3-laptop acceptance (MT-07) and LAN tests (MT-05, MT-06, MT-08) are **NOT RUN**.
    - Hardware tests were not part of the Phase 7 report run.
18. **Random keys in tests.** Key bundles in tests are CSPRNG-generated on every run, so a key-specific failure would not reproduce automatically. Test data is seeded.
19. **IT-06/IT-07 timing.** The relay CLI has no "exit after session" option, so it runs for a fixed 12 s (`--duration`). That sets the minimum runtime of these tests and assumes the endpoints finish within 12 s; they currently need about 2 s.
20. **Watchdog behaviour.** A hang longer than 120 s aborts the whole pytest run; tests not reached are reported NOT RUN, never passed.
21. **Physical UAT NOT RUN.** Every physical measurement is missing: Wi-Fi latency, jitter, underruns, CPU on the lab laptops, acoustic mouth-to-ear latency. Localhost numbers do not include Wi-Fi or audio devices.
22. **Python cost of the classical layers.** About 610 µs per frame here, which is about 3 % of one core per direction per endpoint. A much slower lab laptop could get close to real time; measure it on the lab laptops (P7) before the demo.
23. **Latency method error.** The validation error was 2 ms in one run and 15 ms in another. The relay's sleep and the scheduler add a few ms, so do not quote L2 results more precisely than about ±15 ms around step changes.
24. **CPU sampling resolution.** About 1.6 % of one core per 1 s sample, from Windows timer ticks; the means are reliable, single samples are not.
25. **Python installer.** It is not in the release. Laptops without Python 3.12 64-bit need `python-3.12.10-amd64.exe` brought by USB; it can be added to the package with `--python-installer`.
26. **Build ID changes with any code edit** in `src/securevoice`. After an edit, rebuild the release and reinstall it on all three laptops, or the handshake refuses the connection.
27. **`keys\demo.svkey` on this laptop.** `diagnose --role relay` correctly FAILs here, so this laptop must not be the relay unless the key is deleted.
28. **PENDING items in the deliverables.** The paper and the slides contain visible red/marked PENDING text: author names, e-mails, city, instructor name, the physical acceptance results and the acoustic latency. They must be replaced with real data before submission.
29. **Discussion date unknown.** The course sheet gives weeks 10–13 of Fall 2026. The early-submission mark needs submission 2 days before the actual date.
30. **Paper compile check uses Tectonic (XeTeX).** Overleaf uses pdfLaTeX; the zip is meant for it but has not been compiled there yet.

## 8. Next steps

**Phase 9 approved (2026-11-30). All planned phases are implemented; awaiting the user's instruction.** What only the team can do, in order (see `docs/rubric_checklist.md`):
1. Supply both students' names and e-mails (optionally the city and the instructor's name).
2. Confirm the discussion date and submission channel with the instructor. Submit 2 days earlier.
3. Run the physical lab (`docs/lab_procedure.md`) and supply the redacted evidence. Then regenerate the reports, paper and slides, and replace every PENDING; none may remain at submission.

Remaining optional work: the parts of the Phase 5 workbench not covered by the CA experiment, such as Playfair-only ciphertext-only attacks on longer texts.

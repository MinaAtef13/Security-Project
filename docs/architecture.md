# SecureVoice Architecture (Phase 1 plan, approved 2026-11-29)

**Status.** This document is the approved design. Nothing in it is implemented yet unless `PROJECT_STATUS.md` says so. Every test it lists is **NOT RUN** until a phase reports a result.

## 1. Rubric requirements vs. engineering proposals

**Required by the course** (rubric pp. 1–3 and the grading sheet):
- Three cryptographic algorithms combined in sequential layers, each with an encryption and a decryption model, grounded in related articles.
- A GUI.
- Unit tests covering at least 5 cases, plus integration tests, with an analysis of the results that discusses errors.
- A 3-laptop acceptance test (source, MITM, destination) using voice messages of about one minute, working in **two directions**.
- Passive and active MITM cryptanalysis, each "included with clarification".
- An IEEE-format paper and a 5–10 slide deck.

The rubric lists Affine and Playfair as examples on p.2 and AES on p.3.

**Our engineering proposals** (not prescribed by the course):
- The layer order Affine → Playfair → AES.
- AES-GCM as the AES mode.
- The 25-letter binary-to-letter encoding, and the Z25 adaptation of Affine.
- The key-file + HKDF key management.
- TCP length-prefixed framing and the handshake.
- The application-owned relay and its attack set.
- 16 kHz / 20 ms audio.

**Course guidance we deliberately depart from:** the setting document sends the key/IV in-band. We never put keys on the network.

## 2. Components (one application, three roles)

```
            +------------------------- securevoice app -------------------------+
 GUI (Qt) ->| controller (role, config, lifecycle)   metrics   redacting logger  |
            |      |                                                            |
            | audio: capture(mic|WAV|synthetic) -> [bounded Q] -> sender thread |
            |        playback(speaker|WAV|null) <- jitter buffer <- recv thread |
            |      |                                     ^                      |
            | crypto: L0 -> Affine25 -> Playfair5x5 -> AES-GCM (per direction)  |
            | protocol: framing (len-prefix, header/AAD), handshake, replay     |
            | net: Endpoint (Source/Destination) | Relay (MITM, no keys)        |
            | lab: passive stats, attack policies, classical workbench, charts  |
            +-------------------------------------------------------------------+
```

**Concurrency model: threads, not asyncio.**
- Each endpoint runs a socket reader thread and a socket writer thread with a bounded queue.
- Capture and playback run in sounddevice callback threads.
- Crypto runs on the socket threads.
- The Qt GUI stays on the main thread. It talks to the Qt-free core through signals and bridges.

## 3. Data flow (S→D; D→S is the mirror image with its own keys)

```
mic/WAV -> PCM 640B -> L0 (2560 letters) -> Affine25 -> Playfair5x5 -> ASCII 2560B
  -> AES-GCM(K_s2d, IV=prefix_s2d||seq, AAD=header32) -> [len|hdr|C|tag]
  -> TCP -> RELAY (reads header only; pass / log / attack) -> TCP
  -> verify len & header -> replay check (seq) -> AES-GCM open (fail = drop + count)
  -> Playfair^-1 -> Affine^-1 -> L0^-1 (validate) -> jitter buffer -> speaker/WAV
```

## 4. Topologies

```
Localhost:  [Dest 127.0.0.1:50001 listen] <-- [Relay connects 50001 | listens 50002] <-- [Source connects 50002]
            (also "direct" mode: Source -> Dest:50001, used as the baseline)

3 laptops:  Laptop D 192.168.x.D  0.0.0.0:12347 listen
            Laptop M connects D:12347, listens 0.0.0.0:12348
            Laptop S connects M:12348   (authorized LAN or hotspot that allows client-to-client traffic)
```

**Configuration.** Roles, IP addresses, ports and audio devices are all set from the GUI and saved to a JSON config file, which never contains secrets.

**Start-up order:** Destination, then Relay, then Source.

**Relay scope.** The relay only handles connections that our application opens. There is no third-party interception and no ARP or DNS poisoning.

## 5. Sequence

```
S                      M (relay, no keys)               D
|                      |------- TCP connect ----------->| (D listening first)
|---- TCP connect ---->|                                |
|-- HELLO{ver,salt_S} ---------------------------------->|
|<------------------------- HELLO_ACK{ver,salt_D} -------|
| derive keys          |                    derive keys |
|-- CONFIRM_S = HMAC(Kconf, "S"||transcript) ----------->| verify
|<---------------- CONFIRM_D = HMAC(Kconf, "D"||transcript)|
|== AUDIO s2d seq 0,1,2... ============================>|   (relay may tamper/replay/drop)
|<========================== AUDIO d2s seq 0,1,2... ====|   full duplex at the same time
|-- PING/PONG (RTT, keepalive 1 s) ---------------------|
|-- BYE ------------------------------------------------>| graceful close; relay closes both legs
```

**Session identity.** `session_id = SHA-256(transcript)[:8]`, where the transcript is HELLO followed by HELLO_ACK.

**What the confirmation catches.** It fails if the relay altered the salts or versions, or if an endpoint is using the wrong master key. Either way, the session is aborted before any audio is sent.

## 6. Wire format

```
| len u32 (header+body) | header 32 B (= AAD) | body: AES-GCM ciphertext (4n B) + tag 16 B |

header: magic "SV"(2) ver(1) type(1) direction(1) flags(1) reserved(2)
        session_id(8) seq u64(8) send_time_ms u32(4) payload_len u32(4)
types:  HELLO, HELLO_ACK, CONFIRM, AUDIO, PING, PONG, BYE
nonce:  direction prefix (4 B) || seq (8 B)  = 96 bits
```

## 7. Bounds, buffers, robustness

**Audio frames**
- Default 20 ms at 16 kHz, which is 640 B of PCM. Allowed range: 10–60 ms.
- The fallback rate is 8 kHz.

**Size limits**
- The maximum body is 4 × 1920 + 16 = 7696 B.
- The protocol caps the body at **8192 B**. If the length prefix exceeds 8192 + 32, that is a framing error and the connection is closed.

**Replay protection**
- The receiver accepts a frame only if seq > last_seq.
- A forward gap is counted as dropped frames.
- A seq at or below last_seq is rejected and counted as a replay or reorder.
- A frame replayed from another session fails, because session keys differ.

**Malformed or failing frames**
- Bad magic or version, an unknown type, a length mismatch, or `payload_len % 4 != 0`: drop the frame and count it.
- Tag failure: drop and count, but keep the connection open so attacks can be demonstrated. If there are more than 50 failures within 5 s, close the connection.
- A valid tag followed by an L0 validation failure means a key or internal mismatch: close the connection.

**Buffers**
- Capture queue: at most 10 frames; when full, the oldest frame is dropped.
- Jitter buffer: target 60 ms, maximum 200 ms. Overflow drops the oldest frame; underrun plays silence. Both are counted.
- The send queue is bounded, so latency cannot grow without limit.

**Shutdown and reconnect**
- Shutdown order: stop capture → flush → BYE → close sockets → stop playback → finalise WAV.
- An idle connection is closed after 5 s; a keepalive is sent every 1 s.
- Reconnect backoff is 1, 2, 4 s, capped at 10 s. Each reconnect starts a new handshake, which yields new keys, so seq can safely restart at 0.
- If one leg of the relay drops, the relay closes the other leg and goes back to listening.

**Logging and stored data**
- Logs pass through a redaction filter and contain metadata only: never keys, PCM, or classical intermediate text.
- Relay captures contain ciphertext and headers only, in `captures/`.
- Plaintext WAV files exist only on the endpoints, in `recordings/`.
- All of the above are git-ignored and kept outside OneDrive.

## 8. Bandwidth and latency

**Bandwidth (computed)**

| Rate | Frame | PCM B | Wire B | kbit/s per direction |
|---|---|---|---|---|
| 16 kHz | **20 ms (default)** | 640 | 2612 | **1044.8** |
| 16 kHz | 40 ms | 1280 | 5172 | 1034.4 |
| 8 kHz | 20 ms | 320 | 1332 | 532.8 |

- Full duplex over two links through a hotspot means about 4 air-hops per direction. That is roughly 8.4 Mbit/s of airtime, which must be measured in Phase 7.
- Frame size does not depend on content, so there is no length side channel. We transmit continuously and never suppress silence.

**Latency estimate (to be measured in Phase 4)**

| Stage | Estimate |
|---|---|
| Capture | 20 ms |
| Crypto | under 1 ms |
| Wi-Fi, 2 hops | 2–20 ms |
| Jitter buffer | 60 ms |
| Output buffer | 20–40 ms |
| **Mouth to ear** | **about 105–145 ms** |

ITU-T G.114 (05/2003) gives 400 ms as the planning limit for one-way delay.

## 9. Folder structure and dependencies

```
src/securevoice/
  crypto/    codec25.py affine25.py playfair5.py aead.py keys.py classical_codec.py protector.py   (implemented in Phase 4)
  app/       voice_link.py secure_session.py
  protocol/  header.py framing.py codec.py                       (implemented in Phase 3)
  net/       connection.py endpoints.py channel.py handshake.py  (Phase 3)
  lab/       relay.py attacks.py observer.py   (keyless lab relay, Phase 6 option B)
  gui/       app.py main_window.py endpoint_page.py relay_page.py widgets.py theme.py   (Phase 6)
  testing/   insecure_plaintext.py   (Phase 3 test harness only)
  audio/     format.py pcm.py devices.py buffers.py streams.py sources.py wavio.py synthetic.py engine.py   (implemented in Phase 2)
  app/       config.py controller.py metrics.py logging_setup.py
  gui/       main_window.py panels/*.py widgets/*.py
  cli/       headless.py         (used by integration tests)
  lab/       passive_stats.py workbench.py charts.py
tests/ unit/ integration/ conftest.py (synthetic + temporary WAV fixtures)
tools/ audio_demo.py net_demo.py keygen.py bench_crypto.py make_wheelhouse.ps1 (planned)
docs/ architecture.md crypto_models.md references.md uat_procedure.md
```

**Dependencies**
- Runtime: cryptography 50.0.2 (installed).
- Planned: PySide6 6.12.0, sounddevice 0.5.6, numpy 2.5.5.
- Lab: matplotlib 3.11.2.
- Development: pytest 9.2.0.
- Optional: python-pptx 1.0.2.

All versions come from PyPI as of 2026-11-29. Only cryptography and pytest are installed so far.

**Platform notes**
- PySide6 6.12.0 ships Windows wheels for CPython 3.10 and later (abi3).
- The sounddevice Windows wheel bundles the PortAudio DLL.
- WASAPI shared mode needs `WasapiSettings(auto_convert=True)` for 16 kHz audio (available since 0.4.7). This is still to be verified on real hardware.

## 10. Interface contracts (signatures only)

- `encode_bytes(bytes) -> str` / `decode_letters(str) -> bytes`
  - Raises `EncodingError` on a bad length, alphabet or pair position.
- `Affine25(key).encrypt(str) -> str` / `.decrypt(str) -> str`
- `Playfair5(perm25).encrypt_pairs(str) -> str` / `.decrypt_pairs(str) -> str`
  - Input must have even length and distinct letters in each aligned pair. No fillers.
- `FrameCrypto(dir_keys).seal(header, pcm) -> bytes` / `.open(header, ct) -> bytes`
  - Raises `InvalidTag` or `FrameError`.
- `FrameHeader.pack() -> bytes` / `FrameHeader.unpack(bytes) -> FrameHeader`
- `read_frame(sock) -> (FrameHeader, body)` / `write_frame(sock, FrameHeader, body)`
  - Both enforce the size bounds.
- `run_handshake(sock, role, master_key) -> (SessionKeys, session_id)`
- `AudioSource.read_frame() -> bytes | None` / `AudioSink.write_frame(bytes)`
- `Endpoint(role, config, source, sink, metrics).start()` / `.stop()`
- `Relay(listen_addr, upstream_addr, attack: AttackPolicy, capture_dir).start()` / `.stop()`
- `AttackPolicy.on_frame(direction, header, body) -> list[bytes]`
  - Return `[]` to drop, one frame to pass or tamper, several frames to replay or inject.
- `Metrics`: counters for sent, received, auth_fail, replay_reject, gap, underrun, overrun, rtt_ms and bytes. Exported as CSV.

## 11. Key provisioning (proposal)

**Master key file**
- One endpoint generates a 256-bit master key file.
- It is copied by USB to the Source and Destination laptops only, never to the MITM laptop.
- The GUI shows a fingerprint so both ends can confirm they hold the same key.
- The file lives outside the repository and OneDrive, and is deleted after the lab.

**Per-session derivation**
- HKDF-SHA256 uses `salt_S || salt_D` as the salt.
- The `info` label includes the version, session_id, direction (s2d or d2s) and the layer name.
- Each direction therefore gets its own AES key, nonce prefix, Affine key (a ∈ Z25* \ {1}, b) and Playfair permutation.
- If the classical parameters of the two directions ever collide, they are re-derived with a counter.
- A separate key-confirmation key is also derived.

## 12. Milestones and tests

On 2026-11-29 the phases were reordered at the user's request: audio moved to Phase 2.

Status per phase is tracked in `PROJECT_STATUS.md`.

| Phase | Scope | Tests |
|---|---|---|
| 1 | Research and architecture (this document) | No code. Maths checked in a scratch script; see `crypto_models.md` |
| 2 | Real-time audio module (`docs/audio.md`) | Format and PCM conversion, buffers, device selection, lifecycle with a fake backend, WAV I/O, loopback/duplex, independence; hardware smoke tests |
| 3 (done 2026-11-29) | TCP network layer + audio integration (`docs/network.md`). The user reordered: network before crypto | Framing, partial/coalesced input, oversized frames, full duplex, disconnects, timeouts, BYE, guards; integration IT-01..IT-03 |
| 4 (done 2026-11-29) | Crypto v2 + authenticated handshake, plugged in through `PayloadCodec` / `FrameProtector` / `Handshake`. See `crypto_models.md` | Property tests for L0, Affine25 and Playfair5; the 0x5C worked example → `MVXK`; Playfair Wikipedia and MONARCHY vectors; AES-256-GCM known-answer test against NIST CAVP `gcmEncryptExtIV256`; HKDF separation; nonce and seq guards; benchmark |
| 5 | Controlled MITM simulation and cryptanalysis (designed; **relay core built in Phase 6 option B**; workbench, layer statistics, charts and report still pending) | Relay scope/passthrough/AC-0…AC-10 done (`tests/integration/test_lab_relay.py`); CA-1…CA-8 and PA-2 pending |
| 6 (done 2026-11-30) | PySide6 GUI (`docs/gui.md`) + keyless lab relay core | GT-01…GT-10 offscreen; real screenshots in `docs/screenshots/` |
| 7 | MITM lab | One expected-counter test per attack mode. Passive statistics: entropy, χ², sizes, timing. Synthetic classical workbench attacks. Charts |
| 8 | Distribution and UAT | Offline wheelhouse install, firewall rule, localhost dry run. The **team runs** the 3-laptop, ~1-minute, two-direction test |
| 9 | Paper and slides | IEEE LaTeX for Overleaf; 5–10 slide deck |

## 13. Rubric evidence plan

| Rubric item | Evidence |
|---|---|
| References | Verified table in `references.md` |
| Cryptographic models | `crypto_models.md`: models, worked examples, weakness analysis |
| GUI | Screenshots of each role |
| Unit tests | pytest report |
| Integration tests | Localhost 3-process report, including errors |
| UAT | Team-run logs, WAVs and photos (never fabricated) |
| Passive analysis | Capture statistics and charts, with the explanation |
| Active attacks | Table of attack → detection → counter, plus workbench results |
| Slides and paper | Phase 8 |

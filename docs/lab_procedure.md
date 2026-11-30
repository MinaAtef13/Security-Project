# SecureVoice — Physical three-laptop acceptance test (Phase 8)

**Status: NOT RUN.** This procedure has not been executed. Every physical result stays NOT RUN until the team supplies the evidence collected with these steps. Localhost rehearsal results are reported separately and are not physical evidence.

## Roles and addresses

| Laptop | Role | Port | Has the `.svkey`? |
|---|---|---|---|
| A | Source | — (connects to B) | yes |
| B | Controlled MITM: keyless Lab relay | listens on 50021 | **never** |
| C | Destination | listens on 50020 | yes |

All three join the same authorised network:
- a Windows Mobile Hotspot on one laptop;
- a phone hotspot;
- or a small router or switch.

Write the IPv4 addresses (`ipconfig`) here before starting:

| | A_IP | B_IP | C_IP |
|---|---|---|---|
| Address | | | |

Run order, as required: **C listens → B starts the relay (listens for A, points at C) → A connects to B.**

## 1. Pre-demo checklist (the day before, and again 30 minutes before)

- [ ] All laptops are charged and on AC power if possible, with the power plan set to *Balanced/Best performance*. VPNs are off and notifications muted.
- [ ] The same release zip is installed on A, B and C: `deploy\install.cmd` and `deploy\selftest.cmd` both passed.
- [ ] **The same build** is printed by `tools\diagnose.py` on all three; it is also in the window titles.
- [ ] The `.svkey` is on A and C only, with the same fingerprint shown on both. `deploy\run_relay.cmd` on B shows `[PASS] no keys on relay`.
- [ ] The network profile is **Private** on all three, and the firewall rule is added on B and C (`deploy\firewall_open.ps1`).
- [ ] `lan_check` passes for B→C and A→B (section 2).
- [ ] Headphones are on the listening side, to avoid acoustic feedback. A spare USB stick is ready for evidence.
- [ ] The fixtures exist: `recordings\fixtures\speech_like_60s.wav`, `chirp_60s.wav` and `latency_noise_30s.wav` (`tools\audio_demo.py make-fixtures`).
- [ ] An `evidence\` folder exists on each laptop: `mkdir evidence`.
- [ ] A screen-capture tool is ready (Win+Shift+S). Nobody's personal data is visible on screen.

## 2. Path checks (before any SecureVoice listener runs)

On C:

```powershell
.venv\Scripts\python.exe tools\lan_check.py serve --bind C_IP --port 50020 --once
```

On B:

```powershell
.venv\Scripts\python.exe tools\lan_check.py probe --host C_IP --port 50020 | Tee-Object evidence\P0_lancheck_B_to_C.txt
```

Then on B:

```powershell
.venv\Scripts\python.exe tools\lan_check.py serve --bind B_IP --port 50021 --once
```

On A:

```powershell
.venv\Scripts\python.exe tools\lan_check.py probe --host B_IP --port 50021 | Tee-Object evidence\P0_lancheck_A_to_B.txt
```

Each probe must print `PASS connect` and a throughput of at least about 4 Mbit/s. Each laptop also saves its diagnostics:

```powershell
.venv\Scripts\python.exe tools\diagnose.py --verify --json evidence\P0_diagnose.json
```

## 3. Test runs

Use the exact commands below; replace `A_IP`, `B_IP`, `C_IP` and `KEY` (path to the `.svkey`). Start C first, then B, then A, and wait for each to print `LISTENING` / `Listening on` before starting the next.

### P1: normal encrypted call, 60 s fixtures in both directions, byte-exact (MT-09)

C:

```powershell
.venv\Scripts\python.exe tools\net_demo.py listen --host C_IP --port 50020 --key-file KEY --source-wav recordings\fixtures\chirp_60s.wav --sink-wav evidence\P1_rx_dest.wav --expect-wav recordings\fixtures\speech_like_60s.wav --metrics-csv evidence\P1_destination_metrics.csv --overwrite | Tee-Object evidence\P1_destination.log
```

B:

```powershell
.venv\Scripts\python.exe tools\lab_relay.py --listen B_IP:50021 --dest C_IP:50020 --sessions 1 --metrics-csv evidence\P1_relay_metrics.csv --evidence-out evidence\P1_relay_evidence.json | Tee-Object evidence\P1_relay.log
```

A:

```powershell
.venv\Scripts\python.exe tools\net_demo.py connect --host B_IP --port 50021 --key-file KEY --source-wav recordings\fixtures\speech_like_60s.wav --sink-wav evidence\P1_rx_src.wav --expect-wav recordings\fixtures\chirp_60s.wav --metrics-csv evidence\P1_source_metrics.csv --overwrite | Tee-Object evidence\P1_source.log
```

**Pass if both A and C print:**
- `HANDSHAKE OK` with the same session ID;
- `STREAMS COMPLETE`;
- `BYTE-EXACT … PASS`;
- `auth_failures=0`.

Wi-Fi stalls longer than the send queue can cause real-time drops. They show as `send_dropped`/`seq_gaps` and a FAIL on byte-exactness; record them, as they are PM-5 interruption data. Afterwards, delete the two received WAVs (plaintext audio).

### P2: live voice, about 1 minute each way, GUI (MT-06/MT-07)

1. Start the GUI with `deploy\run_destination.cmd` (C), `run_relay.cmd` (B) and `run_source.cmd` (A).
2. **C:** load KEY; LAN lab mode; bind C_IP; port 50020; input Microphone, output Speakers; **Listen**; press *Record metrics…* → `evidence\P2_destination_metrics.csv`.
3. **B:** listen B_IP:50021, destination C_IP:50020; **Start relay**; *Record metrics…* → `evidence\P2_relay_metrics.csv`.
4. **A:** load KEY; LAN lab mode; remote B_IP:50021; **Connect**; *Record metrics…*.
5. Confirm both endpoints show *Secure session* with matching fingerprints, and *Start audio* on both.
6. Speaker 1 reads a prepared text at A for about 60 s while the listener at C notes intelligibility (1–5) and any dropouts; then swap direction for about 60 s.
7. Take screenshots of all three screens during the call.
8. Stop metrics. Use *Export evidence…* and *Export log…* on both endpoints, then *Disconnect*.

### P3: passive observation (MT-07, during P2)

Take a screenshot of the relay screen showing:
- about 50 frames/s each way;
- 2612-byte frames;
- entropy near 8 bit/byte;
- only public handshake metadata;
- **no** plaintext and **no** keys.

The relay evidence JSON from P1 is the machine-readable record.

### P4: controlled active simulations (MT-08 and MT-10)

Repeat the P1 commands with a scenario on B and **without** `--expect-wav` for the attacked direction on C. Use run numbers 1–3, and seeds 1–3:

```powershell
.venv\Scripts\python.exe tools\lab_relay.py --listen B_IP:50021 --dest C_IP:50020 --sessions 1 --scenario AC-1 --frame 200 --count 3 --seed 1 --evidence-out evidence\P4_AC-1_run1_relay.json | Tee-Object evidence\P4_AC-1_run1_relay.log
```

| Scenario | Expected at the Destination (C) |
|---|---|
| AC-1 bit flip (count 3) | `auth_failures=3`, `seq_gaps=3`, call continues |
| AC-3 replay (count 3) | `seq_rejects=3`, `auth_failures=0`, audio intact |
| AC-4 drop (count 3) | `seq_gaps=3`, `auth_failures=0` |
| AC-5 delay 300 ms (count 1) | audio intact; delay visible in P5-style timing |
| AC-7 handshake tamper | both endpoints: `HANDSHAKE FAILED: key confirmation failed`, no audio |

Save each laptop's log as `evidence\P4_<scenario>_run<n>_<role>.log`. The same scenarios can be armed live in the GUI during P2 (*Arm scenario*), with screenshots of the alerts.

### P5: latency by echo, one clock per laptop (MT-11)

C (echo mode):

```powershell
.venv\Scripts\python.exe tools\net_demo.py listen --host C_IP --port 50020 --key-file KEY --echo --timing-dir evidence\P5_dest | Tee-Object evidence\P5_destination.log
```

B: same as P1, with `--sessions 1`.

A:

```powershell
.venv\Scripts\python.exe tools\net_demo.py connect --host B_IP --port 50021 --key-file KEY --source-wav recordings\fixtures\latency_noise_30s.wav --timing-dir evidence\P5_src | Tee-Object evidence\P5_source.log
```

Then, on the analysis laptop:
1. Put `P5_src\tx.csv`, `P5_src\rx.csv` and `P5_dest\dwell.csv` into one folder.
2. Run `tools\experiments\latency_echo.py analyze --dir <that folder>`.

**Do not** compare the timestamps of A and C directly.

### P6: acoustic mouth-to-ear latency (MT-12)

1. Run a live call A → B → C, with A on the microphone and C on the speaker. Use the GUI, or:
   - `net_demo listen ... --sink-speaker` on C;
   - `net_demo connect ... --source-mic --seconds 60` on A.
2. Place A and C about 1 m apart, with an independent recorder (a phone) halfway between them, recording WAV at 44.1 or 48 kHz.
3. Make 20 sharp claps next to A's microphone, at least 1.5 s apart.
4. Analyse:

   ```powershell
   .venv\Scripts\python.exe tools\experiments\latency_acoustic.py --wav <recording.wav> --out results\physical\<run>\latency_acoustic
   ```

5. State the recorder's distances to the microphone and the speaker: about 2.9 ms per metre.

### P7: CPU, memory and interruptions (MT-13)

This needs no separate run. It is taken from the P1/P2 metrics CSVs of each laptop:
- CPU and working set;
- `seq_gaps`, `send_dropped`, `speaker_underruns`;
- `rx_max_gap_ms`.

Record each laptop's CPU model and RAM from `P0_diagnose.json` / `systeminfo`.

## 4. Evidence hand-in

1. On each laptop, redact the evidence:

   ```powershell
   .venv\Scripts\python.exe tools\redact_evidence.py evidence --out evidence_redacted
   ```

   - this masks long hex/base64, the user profile path, the user name and the computer name;
   - add `--mask-ip` if the addresses should not appear;
   - check screenshots by eye.
2. Copy `evidence_redacted\` from A, B and C into `results\physical\<YYYYMMDD>-lab\{A_source,B_relay,C_destination}\` on the analysis laptop.
3. Run the analyses (P5, P6). Then:

   ```powershell
   .venv\Scripts\python.exe tools\experiments\make_report.py --run results\localhost\<run> --physical results\physical\<YYYYMMDD>-lab
   ```

4. Update the status of MT-xx in `tests\manual_tests.json` only with the evidence that exists (file names in `evidence`).

## 5. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `lan_check probe` times out; ping fails between laptops on the same SSID | Hotspot/router **client isolation** (AP isolation) | Use a Windows Mobile Hotspot on one laptop, another phone, or an Ethernet switch; disable "AP isolation" if the router allows it |
| Probe times out only towards one laptop | Windows firewall or the **Public** network profile on that laptop | Set the profile to Private; run `deploy\firewall_open.ps1` as administrator; allow Python on Private when asked |
| `connection refused` | Nothing listening on that IP/port (wrong IP, wrong order, port in use) | `ipconfig`; start C, then B; `diagnose.py --port 50020` shows whether the port is free |
| Different subnets (e.g. 192.168.137.x vs 10.x) | Laptops on different networks, Ethernet vs Wi-Fi, or a VPN | Same SSID for all; disconnect VPN and Ethernet; bind the Wi-Fi IP |
| `software build mismatch` | Different release on one laptop | Reinstall the same zip (compare `diagnose` build lines) |
| `key confirmation failed` (no relay attack armed) | Different key bundles | Copy the same `.svkey`; compare fingerprints |
| Relay shows `rejected client` | The Source connected to the wrong port or sent something that is not SecureVoice | Source must connect to B_IP:50021 |
| No sound / very low microphone level | Microphone privacy setting, wrong device, muted | Settings → Privacy → Microphone; `diagnose.py --tone --mic`; choose the device in the GUI |
| Echo or howling | Speaker and microphone in the same room without headphones | Headphones on the listening side |
| Install: path-length error | Release unzipped too deep | Move it to e.g. `C:\SecureVoice-0.3.0-<build>\` |

## 6. Offline fallback plan (in this order; label each honestly)

1. **Two laptops, no relay:** A connects directly to C, to demonstrate the encrypted call and both directions. This is not the 3-laptop UAT.
2. **One laptop, three processes:**

   ```powershell
   .venv\Scripts\python.exe tools\experiments\rehearsal_3proc.py --scenarios AC-0 AC-1
   ```

   - or three GUI windows on 127.0.0.1;
   - this is a localhost rehearsal, not physical evidence.
3. **Pre-recorded localhost evidence:** `docs\performance_results.md`, `docs\figures\` and `docs\screenshots\`, all from real localhost runs and labelled as localhost.

Never present a fallback as the physical three-laptop result.

# SecureVoice — Live demonstration script (about 12 minutes)

**Roles:** Presenter = [PENDING: Student 1 name]. Operator at the laptops = [PENDING: Student 2 name].

**Before the session:** complete the pre-demo checklist in [lab_procedure.md](lab_procedure.md) §1–2, and have the deck `slides/SecureVoice_CS401.pptx` open.

**Honesty rule:** say exactly what is shown live and what is a recording or a localhost result. Never present a fallback as the three-laptop result.

## Timeline

| Time | Slide / laptop | What to do | What to say (short) |
|---|---|---|---|
| 0:00 | Slide 1 | Title | Team, course, one-line idea: three layers, attacked by a keyless relay |
| 0:40 | Slide 2 | Problem | "More layers do not automatically mean more security; we measure which layer protects" |
| 1:30 | Slide 3 (4 clicks) | Architecture | Walk the frame left to right; the relay has no keys; C verifies the tag first |
| 2:30 | Slide 4 | Maths | Worked example 0x5C → BFDE → LOZG → MVXK → AES-GCM; nonce = direction ‖ sequence |
| 3:30 | **Live, laptop C** | `deploy\run_destination.cmd` → *Load bundle…* → LAN lab → bind C's IP, port 50020 → **Listen** | "The Destination listens first" |
| 4:00 | **Live, laptop B** | `deploy\run_relay.cmd` (shows `[PASS] no keys on relay`) → listen B's IP:50021, destination C's IP:50020 → **Start relay** → *Record metrics…* | "The relay has no key bundle; the diagnostics prove it" |
| 4:30 | **Live, laptop A** | `deploy\run_source.cmd` → *Load bundle…* → remote **B's** IP:50021 → **Connect** | "The Source deliberately connects to the relay" |
| 5:00 | A and C | Point at *Secure session*, *Key confirmation: passed*, the same fingerprint on both | "Both sides proved they hold the same AES key and classical parameters before any audio" |
| 5:20 | A and C | Microphone + speakers (headphones on the listener) → **Start audio** on both; speak about 30–60 s each way | Two-way voice |
| 6:30 | B | Show about 50 frames/s each way, 2612-byte frames, entropy ≈ 8 bit/byte, the frame table | "Passive attacker: constant-size ciphertext and public handshake fields, nothing else" |
| 7:10 | B | Arm **AC-1**, frame = current + 100, count 3 → **Arm** | "Active attack: flip one bit in three frames" |
| 7:30 | C | Alert: 3 frames failed AES-GCM authentication; auth tile 3; the call continues | "Rejected before decoding; nothing tampered is played" |
| 7:50 | B → C | Arm **AC-3** (replay, count 3) → C: replays rejected | "Authentic but repeated frames are rejected by the sequence check after authentication" |
| 8:20 | A | **Disconnect**; C shows "peer disconnected"; *Export evidence…* on A and C | Clean close; evidence saved |
| 8:50 | Slide 5 (4 clicks) | Cryptanalysis | Brute force, known plaintext and statistics break the classical layers; AES-GCM output is flat |
| 9:50 | Slide 6 (3 clicks) | MITM results | Every manipulation detected; 0 false alarms; 240/240 runs safe (localhost) |
| 10:40 | Slide 7 | Tests and performance | Test count; real-time margin; single-clock latency method |
| 11:20 | Slide 8 | Acceptance test | Say what was run today; the slide's PENDING box is replaced after the lab |
| 11:40 | Slides 9–10 | Conclusion, references | "Security comes from AES-GCM; the classical layers are for teaching, and we measured it" |

## Decision points and fallbacks

| When | Symptom | Action (keep it under 2 minutes) |
|---|---|---|
| 3:30–4:30 | A or B cannot connect | Check the IP and port and the firewall profile (troubleshooting table in lab_procedure.md §5). Still failing → **Fallback 1** |
| Fallback 1 | Relay path broken, LAN works | A connects **directly** to C (two laptops). Say: "This is a two-laptop call; the relay part follows on one laptop." Then show the relay with Fallback 2 |
| Fallback 2 | No working LAN at all | On one laptop: three GUI windows on 127.0.0.1 (Destination → Lab relay → Source), or `tools\experiments\rehearsal_3proc.py --scenarios AC-0 AC-1 --seconds 20`. Say: "This is the same software as three processes on one machine" |
| Fallback 3 | No laptop works | Show `docs\performance_results.md`, `docs\figures\` and `docs\screenshots\`. Say: "These are real localhost results; the physical test is shown in [evidence] / pending" |
| Any time | Howling or echo | Mute playback on one side; headphones on the listener |
| Any time | Build-mismatch error | Wrong package on one laptop: use the laptop with the same build, or Fallback 2 |

## After the demonstration
- Stop metrics recording on all three laptops.
- Redact the evidence (`tools\redact_evidence.py`) and collect it for `results\physical\`.
- Remove the firewall rules and delete the key bundles (deployment.md §7).

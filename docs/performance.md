# SecureVoice — Performance evaluation: methods (Phase 8)

This document defines **how** every Phase 8 number is measured. The numbers themselves are generated from
the measurement CSVs into [performance_results.md](performance_results.md) by
`tools/experiments/make_report.py`; nothing in that file is typed by hand.

Localhost results (one laptop, 127.0.0.1) and physical-lab results (three laptops on a LAN) are kept in
separate folders (`results/localhost/`, `results/physical/`) and separate report sections. Physical results
exist only after the team supplies real evidence; until then they are reported as **NOT RUN**.

## Reproduce

```powershell
.venv\Scripts\python.exe tools\experiments\run_all_localhost.py
```

This runs everything below into `results\localhost\<timestamp>\` and regenerates the report and
`docs\figures\`. Individual experiments: `bench_pipeline.py`, `detection_rates.py`, `latency_echo.py run`,
`rehearsal_3proc.py`, `latency_acoustic.py` (all in `tools\experiments\`, each with `--help`).

Every experiment folder contains a `meta.json` file with:
- CPU model, logical cores, RAM, OS, Python version and package versions;
- the SecureVoice build ID;
- AC/battery state and the Windows power scheme;
- all settings: sample counts, durations, seeds and scenario parameters.

## PM-1 Per-stage processing time

- **Harness:** `bench_pipeline.py`, in-process, no network.
- **Input:** 20 ms frames (640 B) of deterministic synthetic speech-like PCM, 16 kHz mono int16.
- **Keys:** a throwaway in-memory key bundle.
- **Stages timed separately:**
  - encrypt: L0 encode, L1 Affine, L2 Playfair (+ ASCII), L3 AES-256-GCM seal;
  - decrypt: L3 open, L2 Playfair, L1 Affine, L0 decode;
  - also the encrypt total, decrypt total and round trip.
- **Samples:** default 3000 timed frames × 5 runs = 15 000 per stage, after 100 discarded warm-up frames per run.
- **Timer:** `time.perf_counter_ns()` (about 100 ns resolution on Windows).
- **Noise control:** the garbage collector is disabled inside the timed loops.
- **Correctness:** every frame is checked to round-trip byte-for-byte; a mismatch aborts the run.
- **Statistics:** mean, SD, median, p95, p99, min/max, and a 95 % CI of the mean.

## PM-2 Comparison: plaintext baseline, AES-only, full three-layer pipeline

The same harness and frames, in three configurations:

| Configuration | What it does | Where it may run |
|---|---|---|
| plaintext | header pack/unpack + PCM, no encryption | benchmark harness only |
| aes_only | AES-256-GCM directly over the 640 B PCM (656 B body) | `securevoice/testing/aes_only.py`; refuses construction without `benchmark_only=True`; never imported by application code (test PF-09) |
| full | the application pipeline | always used by the application |

## PM-3 Throughput

- **CPU throughput:** frames encrypted and decrypted per second of pure processing time, and the multiple of real time (20 ms of audio per frame).
- **TCP throughput:** one direction over 127.0.0.1, with real `VoiceLink` channels.
  - unpaced, lossless `block` send policy;
  - frames/s from link start until the last frame is released;
  - received audio checked byte-for-byte;
  - 5 runs per configuration.
- Real time needs 50 frames/s per direction.

## PM-4 Expansion and overhead

These are measured on real frames, not only computed:
- 640 B PCM → 2560 letters (×4, L0);
- unchanged through L1 and L2;
- 2576 B after the 16 B GCM tag;
- 2612 B on the wire (+32 B header, +4 B length prefix), which is ×4.081.

Bitrates are derived at 50 frames/s.

## PM-5 Audio interruptions

Per receiver, from the per-second metrics CSV (`--metrics-csv` in `net_demo`/`lab_relay`, and the
*Record metrics* button in the GUI):
- sequence gaps (frames never delivered), send-queue drops, authentication failures;
- speaker underruns (physical runs with speakers);
- the largest gap between consecutive received chunks in each second, from receiver timestamps on one clock. With 20 ms chunks a value well above 20 ms marks an interruption.

## PM-6 CPU and memory

- **Source:** the process itself, sampled once per second, standard library only (`ctypes`: `GetProcessTimes`, `K32GetProcessMemoryInfo`).
- **CPU:** CPU-time change ÷ wall-time change.
  - reported as % of one logical core (100 % = one core busy);
  - and as % of the whole machine (÷ logical cores).
- **Memory:** working set and peak working set in MB.
- The first sample of each process includes start-up and is excluded from the means.
- **Resolution:** Windows advances process CPU times in timer ticks (about 15.6 ms). Each 1-second sample is therefore quantised to steps of about 1.6 % of one core, so single samples of 0 % are normal at low load. Use the mean over the run, not individual points.

## PM-7 Detection rates

`detection_rates.py` runs two real encrypted endpoints and the keyless relay in one process on 127.0.0.1, for every scenario × seed:
- the defaults are 20 seeds and 3 targeted frames per run;
- each run uses a fresh key bundle and a random start frame from the seed.

Outcomes are judged **only from endpoint evidence**:

| Scenario | Counted as detected |
|---|---|
| AC-1, AC-2, AC-6 | AES-GCM authentication failures |
| AC-3, AC-10 | replay / late-frame rejects |
| AC-4 | reported gaps |
| AC-7 | both endpoints refuse before any audio |
| AC-8 | the Destination fails safely |
| AC-8K | both links end and the stream is reported incomplete |
| AC-9 | the link aborts on the authentication-failure limit |
| AC-5 (delay) | not an integrity attack: audio must stay intact |
| AC-0 | measures false positives |

A run counts as *safe handling* when no unauthenticated, duplicated or post-fault audio was released. Rates come with 95 % Wilson score intervals; these stay valid at 0 % and 100 %, where a normal approximation fails.

## CA Classical-layer cryptanalysis vs AES-256-GCM (Phase 9)

`classical_cryptanalysis.py` is an offline harness: synthetic audio only, random throwaway keys, no network and no relay. The application never exposes classical-only output, so the harness runs the classical layers directly, as if AES-GCM were removed, to show what they would leak on their own.

| Experiment | What it does |
|---|---|
| CA-1 | Counts the distinct aligned letter pairs. L0 + Affine + Playfair map every 4-bit nibble to one fixed pair, a 16-entry codebook |
| CA-2 | Known plaintext: counts the known PCM bytes needed, from a random offset, until all 16 entries are seen, then decrypts the whole recording |
| CA-3 | Ciphertext-only: nibble-position profiles of a *different* training signal (synthetic speech, another seed) are matched to the ciphertext letter-pair profiles by an optimal assignment (Hungarian method, test CA-01). Reported: codebook entries correct, byte accuracy, and correlation of the recovered samples. Evaluated on speech (matched prior) and on a chirp (mismatched prior) |
| CA-4 | Affine alone: exhaustive search over the 475 policy keys, and the two-letter algebraic solve |
| CA-5 | AES-GCM contrast, on the same plaintext through the full pipeline: byte entropy, chi-square against uniform, and the empirical mutual information between each plaintext nibble and a like-for-like 16-symbol ciphertext feature at the same position (reported with the plug-in estimator's expected bias) |

## PM-8 End-to-end latency: single-clock methods only

Timestamps from two different computers are **never** subtracted. Their clocks are not synchronised, and the difference can be tens or hundreds of milliseconds, even negative. The GUI's "Latency" tile shows *n/a* in LAN mode for that reason.

### L1: one-way, same machine (localhost only)
- The Source stamps each chunk handed to the link, and the Destination each chunk released by the link.
- Both use `perf_counter_ns`. On Windows this is QueryPerformanceCounter: one system-wide monotonic counter, so stamps from two **processes on the same computer** are comparable.
- Chunks are matched by a content hash: seeded noise makes every 20 ms chunk unique.

### L2: echo round trip (valid on the LAN)
- The Destination runs `net_demo listen --echo`: it sends back every chunk it received, re-encrypted with all three layers.
- The Source measures the round trip on its own clock.
- The Destination measures, on its own clock, how long each chunk waited inside it (the *dwell*).
- `net RTT = RTT − dwell` combines two **durations**, each from a single clock. The only error is clock-rate drift, which is parts per million.
- One-way ≈ net RTT ÷ 2 assumes symmetric paths. Without that assumption the honest bound is 0 < one-way < net RTT, and both are reported.
- **Method check (automated, IT-09):** the relay delays one frame by a known 300 ms (AC-5), and the measured peak increase must match within −10…+40 ms.

### L3: acoustic mouth-to-ear (physical, manual)
- One independent recorder captures a clap next to the Source microphone and its reproduction from the Destination speaker. The delay between the two onsets in the same recording is analysed by `latency_acoustic.py`.
- The analysis code is checked against a synthetic recording with a known delay (`--self-test`).
- Uncertainty:
  - ±1 recorder sample;
  - onset-detection spread, reported as the SD over about 20 claps;
  - sound travel of about 2.9 ms per metre between the devices and the recorder.

What each method includes:

| Method | Includes |
|---|---|
| L1 and L2 | the application path: three-layer encryption and decryption, TCP, the relay |
| L3 | additionally the audio devices: the capture block, the playback jitter buffer (3 × 20 ms prefill) and driver buffers |

## Limitations

- Localhost results show the cost of the software on **this** laptop. A slower lab laptop will scale differently, which is why the release package lets the same experiments run on each lab laptop.
- 127.0.0.1 has no Wi-Fi jitter or loss. Network behaviour is only established by the physical runs.
- Timing results depend on background load and power state, both recorded in `meta.json`. Repeat runs vary by a few percent.
- Synthetic audio is used for reproducibility. The pipeline's cost does not depend on content (fixed-size frames).
- Detection runs are in one process with the relay in-process. The three-process rehearsal confirms the same behaviour across processes for AC-0, AC-1, AC-3, AC-4, AC-5 and AC-10.

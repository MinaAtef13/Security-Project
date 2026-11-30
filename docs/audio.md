# Audio Module (Phase 2)

Package: `src/securevoice/audio/`

The package is independent of networking, crypto and GUI code. Test AU-15 enforces this.

## Components

| File | Role |
|---|---|
| `format.py` | `AudioFormat(sample_rate, channels, chunk_ms)`: int16 PCM, little-endian, interleaved. Validated, with derived sizes |
| `pcm.py` | bytes ↔ int16 samples, float ↔ int16 (clipped), 8/24/32-bit → 16-bit, channel mixing, linear resampling, peak/RMS in dBFS |
| `devices.py` | Device listing; selection by index, name or default; format check before opening; WASAPI `auto_convert`, then fall back to MME, then DirectSound |
| `buffers.py` | `BoundedChunkQueue`: non-blocking put that drops the oldest item. `PlaybackBuffer`: prefill, silence on underrun, drops oldest on overrun, end-of-stream handling |
| `streams.py` | `MicrophoneSource` (`RawInputStream`) and `SpeakerSink` (`RawOutputStream`), with lifecycle, mute, statistics, and device-lost → ERROR |
| `sources.py` / `wavio.py` | `MemorySource`/`MemorySink`, `WavFileSource` (optional real-time pacing and looping), `WavFileSink` (refuses to overwrite by default) |
| `synthetic.py` | Deterministic tone, chirp, multitone, silence, noise, and a 60 s `speech_like` signal |
| `engine.py` | `pump(source, sink)` and `DuplexSession`, which captures/records and plays at the same time |

## Lifecycle

```
CREATED --start--> RUNNING --stop--> STOPPED --start--> RUNNING
   any --close--> CLOSED     (idempotent; always releases the PortAudio stream)
RUNNING --device lost--> ERROR (close() still releases; recreate to recover)
```

**Callback rules.** PortAudio callbacks never block and never raise. Any error inside a callback is counted in `stats.callback_errors`.

**Mute.**
- A muted microphone outputs zeros, so chunk timing stays constant.
- A muted speaker outputs zeros while its buffer keeps draining.

## Default format: trade-offs

The default is 16 kHz, mono, int16, with 20 ms chunks. It is a starting point, not a course requirement.

**Bandwidth**

| Rate | Chunk | PCM B/chunk | Callbacks/s | PCM kbit/s | Future encrypted kbit/s per direction (4n + 52 B per frame) |
|---|---|---|---|---|---|
| 8 kHz | 20 ms | 320 | 50 | 128 | 532.8 |
| **16 kHz** | **20 ms** | **640** | **50** | **256** | **1044.8** |
| 16 kHz | 10 ms | 320 | 100 | 256 | 1065.6 |
| 16 kHz | 40 ms | 1280 | 25 | 256 | 1034.4 |
| 48 kHz | 20 ms | 1920 | 50 | 768 | 3092.8 |

**Quality and cost.**
- 16 kHz covers wideband speech (about 50 Hz–7 kHz). 8 kHz covers only the telephone band (300–3400 Hz).
- 48 kHz triples the bandwidth and adds little for speech.

**Latency.**
- Every chunk adds its own length to the delay.
- Smaller chunks mean more Python callbacks per second, which raises the risk of glitches.

**Estimated one-way audio-path delay** (not yet measured end to end):

| Part | Delay |
|---|---|
| Chunk | 20 ms |
| Device input | ~10–30 ms (WASAPI) |
| Playback prefill (3 chunks) | 60 ms |
| Device output | ~10–30 ms |
| **Total** | **~100–140 ms** |

## Failure handling

| Situation | Behaviour |
|---|---|
| Unknown name or index; wrong channel count | `AudioDeviceError`, listing the available devices |
| Device rejects the format | `AudioFormatError`, listing every attempted device and host API with its default rate |
| WAV with a different format | Converted (`strict=False`), or `AudioFormatError` (`strict=True`) |
| Capture overrun | Oldest chunk dropped; `stats.overruns` incremented |
| Playback underrun | Silence played; `stats.underruns` incremented; buffer re-primes |
| Playback overrun | Oldest audio dropped; counted |
| Device unplugged mid-stream | State becomes ERROR with `last_error` set; `close()` still releases the stream |

## Demo tool: `tools/audio_demo.py`

| Command | Needs hardware? | Purpose |
|---|---|---|
| `list-devices` | No (it only queries) | Show devices and which ones would be selected |
| `make-fixtures` | No | Write synthetic WAVs to `recordings/fixtures/` |
| `wav-loopback IN OUT` | No | WAV → queue → playback buffer → WAV, with a byte-exact check |
| `play-wav FILE` / `tone` | Speaker | Playback |
| `record OUT --seconds N` | Microphone | Record to WAV and print peak/RMS |
| `duplex --play F --record OUT` | Both | Play a fixture while recording the mic at the same time. There is no mic→speaker path |
| `mic-loopback --headphones` | Both | Live mic → speaker. Refuses to run without `--headphones`, to prevent acoustic feedback |

The `recordings/` folder is git-ignored.

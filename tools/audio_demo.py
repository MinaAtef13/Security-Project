"""SecureVoice Phase 2 audio demo / manual verification tool.

Run from the project root, for example:
    .venv\\Scripts\\python.exe tools\\audio_demo.py list-devices
    .venv\\Scripts\\python.exe tools\\audio_demo.py make-fixtures
    .venv\\Scripts\\python.exe tools\\audio_demo.py wav-loopback recordings\\fixtures\\speech_like_60s.wav recordings\\loopback_out.wav
    .venv\\Scripts\\python.exe tools\\audio_demo.py play-wav recordings\\fixtures\\tone_440_3s.wav
    .venv\\Scripts\\python.exe tools\\audio_demo.py record recordings\\mic_test.wav --seconds 5
    .venv\\Scripts\\python.exe tools\\audio_demo.py duplex --play recordings\\fixtures\\chirp_5s.wav --record recordings\\duplex_mic.wav
    .venv\\Scripts\\python.exe tools\\audio_demo.py mic-loopback --seconds 10 --headphones

Output WAVs go under recordings/ (git-ignored). Nothing is uploaded anywhere.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from securevoice.audio import (  # noqa: E402
    AudioError,
    AudioFormat,
    BoundedChunkQueue,
    DuplexSession,
    MemorySource,
    MicrophoneSource,
    PlaybackBuffer,
    SpeakerSink,
    WavFileSink,
    WavFileSource,
    describe_devices,
    load_wav,
    pump,
    select_stream_settings,
    write_wav,
)
from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.audio.pcm import peak_dbfs, rms_dbfs  # noqa: E402


def fmt_from(args) -> AudioFormat:
    return AudioFormat(sample_rate=args.rate, channels=args.channels, chunk_ms=args.chunk_ms)


def device_arg(value):
    if value is None:
        return None
    return int(value) if value.isdigit() else value


def print_stats(label, stats) -> None:
    s = stats.snapshot()
    print(f"{label}: chunks={s['chunks']} bytes={s['bytes']} overruns={s['overruns']} "
          f"underruns={s['underruns']} status_flags={s['status_flags']} callback_errors={s['callback_errors']}"
          + (f" last_error={s['last_error']}" if s["last_error"] else ""))


def cmd_list_devices(args) -> int:
    print(describe_devices())
    fmt = fmt_from(args)
    for kind, dev in (("input", args.input_device), ("output", args.output_device)):
        try:
            print(f"Selected {kind} for {fmt}: {select_stream_settings(fmt, kind, device_arg(dev))}")
        except AudioError as exc:
            print(f"Selected {kind}: NONE ({exc})")
    return 0


def cmd_make_fixtures(args) -> int:
    out = Path(args.out)
    fmt = AudioFormat(16000, 1, 20)
    fixtures = {
        "tone_440_3s.wav": syn.sine_tone(440, 3, amplitude=0.3),
        "chirp_5s.wav": syn.chirp(300, 3400, 5, amplitude=0.3),
        "multitone_3s.wav": syn.multitone((300, 800, 2000), 3, amplitude=0.3),
        "silence_2s.wav": syn.silence(2),
        "noise_3s.wav": syn.white_noise(3, amplitude=0.1, seed=7),
        "speech_like_60s.wav": syn.speech_like(60),
        # Phase 8 physical lab: second 60 s direction, and unique-chunk noise for the echo latency method
        "chirp_60s.wav": syn.chirp(300, 3400, 60, amplitude=0.3),
        "latency_noise_30s.wav": syn.white_noise(30, amplitude=0.05, seed=88),
    }
    for name, pcm in fixtures.items():
        write_wav(out / name, pcm, fmt, overwrite=True)
        print(f"wrote {out / name} ({fmt.duration_of(len(pcm)):.1f} s, {fmt})")
    # A 44.1 kHz stereo file to exercise format conversion.
    from securevoice.audio.pcm import bytes_to_samples, convert_channels, resample_linear, samples_to_bytes
    mono = bytes_to_samples(syn.sine_tone(440, 2, amplitude=0.3), 1)
    stereo44 = samples_to_bytes(convert_channels(resample_linear(mono, 16000, 44100), 2))
    write_wav(out / "tone_440_2s_44k_stereo.wav", stereo44, AudioFormat(44100, 2, 20), overwrite=True)
    print(f"wrote {out / 'tone_440_2s_44k_stereo.wav'} (44.1 kHz stereo, for conversion tests)")
    return 0


def cmd_wav_loopback(args) -> int:
    """WAV -> bounded queue -> playback buffer -> WAV, no audio hardware. Checks byte-exactness."""
    fmt = fmt_from(args)
    src = WavFileSource(args.input, fmt, strict=args.strict)
    expected = src.pcm
    queue = BoundedChunkQueue(maxlen=len(expected) // fmt.bytes_per_chunk + 2)
    buf = PlaybackBuffer(fmt.bytes_per_frame, 3 * fmt.bytes_per_chunk, len(expected) + fmt.bytes_per_chunk)
    t0 = time.perf_counter()
    with src, WavFileSink(args.output, fmt, overwrite=args.overwrite) as sink:
        src.start()
        sink.start()
        while (chunk := src.read_chunk()) is not None:
            queue.put(chunk)
        while (chunk := queue.get_nowait()) is not None:
            buf.write(chunk)
        buf.end_of_stream()
        while buf.available:
            data, _ = buf.read(min(fmt.bytes_per_chunk, buf.available))
            sink.write_chunk(data)
    elapsed = time.perf_counter() - t0
    out_pcm, _, _ = load_wav(args.output, fmt, strict=True)
    exact = out_pcm == expected
    print(f"input  {args.input}: {src.source_info} converted={src.converted}")
    print(f"output {args.output}: {fmt.duration_of(len(out_pcm)):.2f} s")
    print(f"queue overruns={queue.overruns} buffer underruns={buf.underruns} overruns={buf.overruns}")
    print(f"processed {fmt.duration_of(len(expected)):.1f} s of audio in {elapsed * 1000:.1f} ms")
    print(f"BYTE-EXACT: {'PASS' if exact else 'FAIL'}")
    return 0 if exact else 1


def cmd_play_wav(args) -> int:
    fmt = fmt_from(args)
    src = WavFileSource(args.file, fmt, realtime=True, strict=args.strict)
    print(f"playing {args.file} ({src.duration_s:.1f} s, source {src.source_info}, converted={src.converted})")
    with src, SpeakerSink(fmt, device_arg(args.output_device), prefill_chunks=args.prefill) as spk:
        spk.start()
        print(f"output: {spk.settings}")
        src.start()
        pump(src, spk)
        spk.drain(timeout=5)
        print_stats("speaker", spk.stats)
    return 0


def cmd_tone(args) -> int:
    fmt = fmt_from(args).with_(channels=1)
    src = MemorySource(syn.sine_tone(args.freq, args.seconds, fmt.sample_rate, args.amplitude), fmt, realtime=True)
    with src, SpeakerSink(fmt, device_arg(args.output_device)) as spk:
        spk.start()
        print(f"output: {spk.settings}; {args.freq} Hz for {args.seconds} s at amplitude {args.amplitude}")
        src.start()
        pump(src, spk)
        spk.drain(timeout=5)
        print_stats("speaker", spk.stats)
    return 0


def cmd_record(args) -> int:
    fmt = fmt_from(args)
    with MicrophoneSource(fmt, device_arg(args.input_device)) as mic, \
            WavFileSink(args.output, fmt, overwrite=args.overwrite) as sink:
        mic.start()
        sink.start()
        print(f"recording {args.seconds} s from {mic.settings} -> {args.output}")
        moved = pump(mic, sink, max_seconds=args.seconds)
        mic.stop()
        print_stats("microphone", mic.stats)
    pcm, _, _ = load_wav(args.output, fmt, strict=True)
    print(f"saved {fmt.duration_of(moved):.2f} s; peak {peak_dbfs(pcm):.1f} dBFS, RMS {rms_dbfs(pcm):.1f} dBFS")
    return 0


def cmd_duplex(args) -> int:
    fmt = fmt_from(args)
    play_src = WavFileSource(args.play, fmt, realtime=True, strict=args.strict)
    seconds = args.seconds or play_src.duration_s
    session = DuplexSession(
        capture=MicrophoneSource(fmt, device_arg(args.input_device)),
        record=WavFileSink(args.record, fmt, overwrite=args.overwrite),
        playback_source=play_src,
        speaker=SpeakerSink(fmt, device_arg(args.output_device)),
        max_seconds=seconds,
    )
    with session:
        session.start()
        print(f"duplex for {seconds:.1f} s: input {session.capture.settings} | output {session.speaker.settings}")
        session.wait(timeout=seconds + 5)
        session.speaker.drain(timeout=2)
        print_stats("microphone", session.capture.stats)
        print_stats("speaker", session.speaker.stats)
    print(f"recorded {fmt.duration_of(session.bytes_recorded):.2f} s, played {fmt.duration_of(session.bytes_played):.2f} s"
          + (f"; errors: {session.errors}" if session.errors else ""))
    return 1 if session.errors else 0


def cmd_mic_loopback(args) -> int:
    if not args.headphones:
        print("Refusing: live mic->speaker on a laptop's built-in speakers causes acoustic feedback.\n"
              "Plug in headphones and re-run with --headphones.")
        return 2
    fmt = fmt_from(args)
    prefill = max(1, args.delay_ms // fmt.chunk_ms)
    with MicrophoneSource(fmt, device_arg(args.input_device)) as mic, \
            SpeakerSink(fmt, device_arg(args.output_device), prefill_chunks=prefill,
                        max_buffer_chunks=prefill + 10) as spk:
        spk.start()
        mic.start()
        print(f"mic {mic.settings} -> speaker {spk.settings}, ~{args.delay_ms} ms buffer, {args.seconds} s")
        pump(mic, spk, max_seconds=args.seconds)
        print_stats("microphone", mic.stats)
        print_stats("speaker", spk.stats)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rate", type=int, default=16000)
    p.add_argument("--channels", type=int, default=1)
    p.add_argument("--chunk-ms", type=int, default=20)
    p.add_argument("--input-device", help="device index or name substring")
    p.add_argument("--output-device", help="device index or name substring")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list-devices").set_defaults(func=cmd_list_devices)
    s = sub.add_parser("make-fixtures")
    s.add_argument("--out", default="recordings/fixtures")
    s.set_defaults(func=cmd_make_fixtures)
    s = sub.add_parser("wav-loopback")
    s.add_argument("input")
    s.add_argument("output")
    s.add_argument("--strict", action="store_true")
    s.add_argument("--overwrite", action="store_true")
    s.set_defaults(func=cmd_wav_loopback)
    s = sub.add_parser("play-wav")
    s.add_argument("file")
    s.add_argument("--prefill", type=int, default=3)
    s.add_argument("--strict", action="store_true")
    s.set_defaults(func=cmd_play_wav)
    s = sub.add_parser("tone")
    s.add_argument("--freq", type=float, default=440.0)
    s.add_argument("--seconds", type=float, default=2.0)
    s.add_argument("--amplitude", type=float, default=0.1)
    s.set_defaults(func=cmd_tone)
    s = sub.add_parser("record")
    s.add_argument("output")
    s.add_argument("--seconds", type=float, default=5.0)
    s.add_argument("--overwrite", action="store_true")
    s.set_defaults(func=cmd_record)
    s = sub.add_parser("duplex")
    s.add_argument("--play", required=True)
    s.add_argument("--record", required=True)
    s.add_argument("--seconds", type=float)
    s.add_argument("--strict", action="store_true")
    s.add_argument("--overwrite", action="store_true")
    s.set_defaults(func=cmd_duplex)
    s = sub.add_parser("mic-loopback")
    s.add_argument("--seconds", type=float, default=10.0)
    s.add_argument("--delay-ms", type=int, default=200)
    s.add_argument("--headphones", action="store_true", help="confirm headphones are used (prevents feedback)")
    s.set_defaults(func=cmd_mic_loopback)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (AudioError, FileExistsError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted; resources released")
        return 130


if __name__ == "__main__":
    sys.exit(main())

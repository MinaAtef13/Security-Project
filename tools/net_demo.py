"""SecureVoice network demo (headless): one end of a TCP link.

NORMAL (encrypted) mode - Phase 4:  --key-file lab.svkey
    Affine25 -> Playfair5 -> AES-256-GCM, authenticated handshake + key confirmation.
    Live microphone (--source-mic) and speakers (--sink-speaker) are allowed.

TEST HARNESS ONLY (no encryption, fixtures only, never the mic):
    --insecure-plaintext-localhost   both ends 127.0.0.1
    --insecure-plaintext-lab         private LAN / link-local only
--ping-only: handshake + PING/PONG + BYE, no audio (encrypted if --key-file is given).

Examples (two terminals, project root):
  .venv\\Scripts\\python.exe tools\\keygen.py new keys\\lab.svkey
  .venv\\Scripts\\python.exe tools\\net_demo.py listen --host 127.0.0.1 --port 50001 --key-file keys\\lab.svkey --source-wav recordings\\fixtures\\chirp_5s.wav --sink-wav recordings\\sec_rx_at_dest.wav --overwrite
  .venv\\Scripts\\python.exe tools\\net_demo.py connect --host 127.0.0.1 --port 50001 --key-file keys\\lab.svkey --source-wav recordings\\fixtures\\speech_like_60s.wav --sink-wav recordings\\sec_rx_at_source.wav --expect-wav recordings\\fixtures\\chirp_5s.wav --seconds 15 --overwrite
"""

from __future__ import annotations

import argparse
import csv
import logging
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from securevoice.app.secure_session import SecureHandshake, codec_for_role  # noqa: E402
from securevoice.app.voice_link import InsecureModeError, VoiceLink  # noqa: E402
from securevoice.audio import (  # noqa: E402
    AudioError,
    AudioFormat,
    MemorySink,
    MemorySource,
    MicrophoneSource,
    SpeakerSink,
    WavFileSink,
    WavFileSource,
    load_wav,
)
from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.crypto.keys import KeyBundleError, load_bundle  # noqa: E402
from securevoice.net import (  # noqa: E402
    HandshakeError,
    Listener,
    MessageChannel,
    NetError,
    ParameterHandshake,
    Role,
    connect,
)
from securevoice.perf.recorder import MetricsRecorder  # noqa: E402
from securevoice.perf.taps import EchoBridge, TimestampTapSink, TimestampTapSource  # noqa: E402
from securevoice.version import version_string  # noqa: E402

SYNTH = {
    "tone": lambda s: syn.sine_tone(440, s, amplitude=0.3),
    "chirp": lambda s: syn.chirp(300, 3400, s, amplitude=0.3),
    "speech": lambda s: syn.speech_like(s),
    "noise": lambda s: syn.white_noise(s, amplitude=0.1, seed=7),
}


def say(msg: str) -> None:
    print(msg, flush=True)


def make_source(args, fmt):
    if args.source_wav:
        return WavFileSource(args.source_wav, fmt, realtime=not args.fast)
    if args.source_synth:
        return MemorySource(SYNTH[args.source_synth](args.synth_seconds), fmt, realtime=not args.fast)
    if args.source_mic:
        return MicrophoneSource(fmt, device=args.input_device)
    return None


def make_sink(args, fmt):
    if args.sink_wav:
        return WavFileSink(args.sink_wav, fmt, overwrite=args.overwrite)
    if args.sink_speaker:
        return SpeakerSink(fmt, device=args.output_device)
    return MemorySink(fmt)


def print_stats(channel, link=None) -> None:
    c, ch = channel.conn.stats, channel.stats
    rtt = f"{ch.avg_rtt_ms:.2f} ms avg / {ch.last_rtt_ms:.2f} ms last" if ch.avg_rtt_ms is not None else "n/a"
    say(f"connection: status={channel.conn.status.value} reason={channel.conn.close_reason!r} "
        f"frames tx/rx={c.frames_sent}/{c.frames_received} bytes tx/rx={c.bytes_sent}/{c.bytes_received} "
        f"send_dropped={c.send_dropped} protocol_errors={c.protocol_errors}")
    say(f"channel: secure={channel.secure} confirmed={channel.confirmed} msgs tx/rx={ch.messages_sent}/{ch.messages_received} "
        f"pings={ch.pings_sent} pongs={ch.pongs_received} RTT={rtt} auth_failures={ch.auth_failures} "
        f"seq_gaps={ch.seq_gaps} seq_rejects={ch.seq_rejects} header_errors={ch.header_errors} bye_received={ch.bye_received}")
    if link is not None:
        v = link.stats
        say(f"voice: chunks tx/rx={v.chunks_sent}/{v.chunks_received} pcm bytes tx/rx={v.pcm_bytes_sent}/"
            f"{v.pcm_bytes_received} eos tx/rx={v.eos_sent}/{v.eos_received} decode_errors={v.decode_errors}"
            + (f" errors={v.errors}" if v.errors else ""))


def metrics_row(channel, link, rx_tap, base_sink) -> dict:
    """Per-second counters for --metrics-csv (fixed keys; no audio content, no keys)."""
    c, ch, v = channel.conn.stats, channel.stats, link.stats
    row = {"frames_tx": c.frames_sent, "frames_rx": c.frames_received, "bytes_tx": c.bytes_sent,
           "bytes_rx": c.bytes_received, "send_dropped": c.send_dropped, "auth_failures": ch.auth_failures,
           "seq_gaps": ch.seq_gaps, "seq_rejects": ch.seq_rejects, "rtt_ms_avg": ch.avg_rtt_ms,
           "rtt_ms_last": ch.last_rtt_ms, "chunks_tx": v.chunks_sent, "chunks_rx": v.chunks_received,
           "decode_errors": v.decode_errors, "encode_ms_avg": round(v.encode_ms_avg, 4),
           "decode_ms_avg": round(v.decode_ms_avg, 4),
           "rx_max_gap_ms": round(rx_tap.take_max_gap_ms(), 2) if rx_tap is not None else None,
           "speaker_underruns": None, "speaker_overruns": None}
    if isinstance(base_sink, SpeakerSink):
        row.update(speaker_underruns=base_sink.stats.underruns, speaker_overruns=base_sink.stats.overruns)
    return row


def write_timing(out: Path, tx_tap, rx_tap, bridge) -> None:
    """Per-chunk timestamps on THIS process's clock (perf_counter_ns) and, for --echo, dwell durations."""
    out.mkdir(parents=True, exist_ok=True)
    for name, tap in (("tx.csv", tx_tap), ("rx.csv", rx_tap)):
        if tap is not None:
            with open(out / name, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["chunk", "t_ns", "key"])
                w.writerows(tap.records)
    if bridge is not None:
        with open(out / "dwell.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["key", "dwell_ns"])
            w.writerows(bridge.dwell)
    say(f"TIMING written to {out}")


def run_session(conn, role: Role, args) -> int:
    fmt = AudioFormat(args.rate, args.channels, args.chunk_ms)
    insecure = args.insecure_plaintext_localhost or args.insecure_plaintext_lab
    secure = args.key_file is not None
    channel = MessageChannel(conn, role, secure=secure).start()
    codec = None
    try:
        if secure:
            bundle = load_bundle(args.key_file)
            say(f"KEY BUNDLE fingerprint {bundle.fingerprint} (compare on both endpoints)")
            handshake = SecureHandshake(bundle, fmt.sample_rate, fmt.channels, fmt.chunk_ms, timeout=args.handshake_timeout)
            if not args.ping_only:
                codec = codec_for_role(bundle, role)
        else:
            if not args.ping_only:
                from securevoice.testing.insecure_plaintext import BANNER, InsecurePlaintextCodec  # test harness only
                codec = InsecurePlaintextCodec(allow_insecure_plaintext=True)
                say(BANNER)
            handshake = ParameterHandshake({"proto": 1, "rate": fmt.sample_rate, "channels": fmt.channels,
                                            "chunk_ms": fmt.chunk_ms, "codec": codec.name if codec else "none"},
                                           timeout=args.handshake_timeout)
        ctx = handshake.perform(channel)
    except (HandshakeError, NetError, KeyBundleError, FileNotFoundError) as exc:
        say(f"HANDSHAKE FAILED: {exc}")
        channel.close("handshake failed")
        print_stats(channel)
        return 1
    say(f"HANDSHAKE OK role={role.value} session={ctx.session_id.hex()} {fmt} "
        f"mode={'AES-256-GCM + Affine25/Playfair5' if secure else ('insecure-plaintext TEST' if insecure else 'ping-only')}")

    if args.ping_only:
        t_end = time.monotonic() + args.seconds
        while time.monotonic() < t_end and channel.is_open:
            time.sleep(0.5)
        channel.close("done")
        print_stats(channel)
        return 0

    source = sink = link = bridge = rec = None
    tx_tap = rx_tap = None
    finished = False
    try:
        if args.echo:  # measurement mode: send back what was received (still all three layers)
            bridge = EchoBridge(fmt, idle_end_s=args.echo_idle)
            source, sink = bridge.source, bridge.sink
        else:
            source = make_source(args, fmt)
            sink = make_sink(args, fmt)
        base_sink = sink
        if args.timing_dir or args.metrics_csv:
            if source is not None and not args.echo:
                source = tx_tap = TimestampTapSource(source)
            sink = rx_tap = TimestampTapSink(fmt, sink)
        link = VoiceLink(channel, codec, source, sink, max_seconds=args.seconds,
                         send_policy="block" if args.fast else "drop_oldest",
                         allow_insecure_lab=args.insecure_plaintext_lab)
        link.start()
        if args.metrics_csv:
            rec = MetricsRecorder(args.metrics_csv, lambda: metrics_row(channel, link, rx_tap, base_sink),
                                  label=f"{role.value}{'-echo' if args.echo else ''}").start()
        finished = link.wait_finished(timeout=args.timeout)
        say(f"STREAMS {'COMPLETE' if finished else 'INCOMPLETE (timeout or link lost)'}")
        if isinstance(base_sink, SpeakerSink):
            base_sink.drain(timeout=5)
    except (InsecureModeError, AudioError, FileExistsError, FileNotFoundError) as exc:
        say(f"ERROR: {exc}")
        channel.close("setup error")
        return 1
    finally:
        if rec is not None:
            rec.stop()
        if link is not None:
            channel.close("done")
            link.close()
        else:
            for ep in (source, sink):
                if ep is not None:
                    ep.close()
    print_stats(channel, link)
    sink = base_sink
    if args.timing_dir:
        write_timing(Path(args.timing_dir), tx_tap, rx_tap, bridge)

    rc = 0 if finished and not link.stats.errors else 1
    if args.expect_wav:
        expected, _, _ = load_wav(args.expect_wav, fmt)
        if args.sink_wav:
            received, _, _ = load_wav(args.sink_wav, fmt, strict=True)
        elif isinstance(sink, MemorySink):
            received = sink.data
        else:
            received = b""
        exact = received == expected
        say(f"RECEIVED {fmt.duration_of(len(received)):.2f} s; BYTE-EXACT vs {args.expect_wav}: {'PASS' if exact else 'FAIL'}")
        rc = rc or (0 if exact else 1)
    return rc


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=["listen", "connect"])
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=12347)
    p.add_argument("--role", choices=["source", "destination"], help="default: connect=source, listen=destination")
    p.add_argument("--key-file", help="SecureVoice key bundle (.svkey): enables the encrypted mode")
    p.add_argument("--rate", type=int, default=16000)
    p.add_argument("--channels", type=int, default=1)
    p.add_argument("--chunk-ms", type=int, default=20)
    src = p.add_mutually_exclusive_group()
    src.add_argument("--source-wav")
    src.add_argument("--source-synth", choices=sorted(SYNTH))
    src.add_argument("--source-mic", action="store_true", help="live microphone (encrypted mode only)")
    p.add_argument("--synth-seconds", type=float, default=10.0)
    snk = p.add_mutually_exclusive_group()
    snk.add_argument("--sink-wav")
    snk.add_argument("--sink-speaker", action="store_true")
    p.add_argument("--input-device")
    p.add_argument("--output-device")
    p.add_argument("--expect-wav", help="compare received audio byte-for-byte with this WAV")
    p.add_argument("--seconds", type=float, help="max seconds to send (ping-only: run time, default 5)")
    p.add_argument("--fast", action="store_true", help="no real-time pacing (tests); lossless 'block' send policy")
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--handshake-timeout", type=float, default=10.0)
    p.add_argument("--accept-timeout", type=float, default=120.0)
    p.add_argument("--connect-retries", type=int, default=3)
    p.add_argument("--ping-only", action="store_true")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--insecure-plaintext-localhost", action="store_true")
    mode.add_argument("--insecure-plaintext-lab", action="store_true")
    p.add_argument("--overwrite", action="store_true")
    p.add_argument("--metrics-csv", help="Phase 8: per-second CPU/memory/frames/gaps/RTT CSV (no audio, no keys)")
    p.add_argument("--timing-dir", help="Phase 8: write per-chunk timestamps (tx.csv/rx.csv, dwell.csv with --echo)")
    p.add_argument("--echo", action="store_true",
                   help="Phase 8 latency measurement: send received audio straight back (encrypted mode only)")
    p.add_argument("--echo-idle", type=float, default=2.0, help="--echo ends this long after the last received chunk")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    insecure = args.insecure_plaintext_localhost or args.insecure_plaintext_lab
    if args.key_file and insecure:
        p.error("--key-file (encrypted) and the insecure plaintext test flags are mutually exclusive")
    if not args.key_file and not insecure and not args.ping_only:
        p.error("audio needs --key-file (encrypted). Plaintext exists only as a test harness "
                "(--insecure-plaintext-localhost / --insecure-plaintext-lab, fixtures only).")
    if args.source_mic and not args.key_file:
        p.error("--source-mic is allowed only in encrypted mode (--key-file)")
    if args.echo and (not args.key_file or args.source_wav or args.source_synth or args.source_mic
                      or args.sink_wav or args.sink_speaker or args.ping_only):
        p.error("--echo needs --key-file and replaces the source and sink options")
    say(f"BUILD {version_string()}")
    for name in ("input_device", "output_device"):
        v = getattr(args, name)
        if v is not None and v.isdigit():
            setattr(args, name, int(v))
    if args.ping_only and args.seconds is None:
        args.seconds = 5.0
    role = Role(args.role) if args.role else (Role.SOURCE if args.mode == "connect" else Role.DESTINATION)

    try:
        if args.mode == "listen":
            with Listener(args.host, args.port) as listener:
                say(f"LISTENING {listener.address[0]}:{listener.port}")
                conn = listener.accept(timeout=args.accept_timeout)
                if conn is None:
                    say("ERROR: no connection within accept timeout")
                    return 1
                stop_rejecting = threading.Event()
                listener.reject_extra_connections(stop_rejecting)
                say(f"CONNECTED from {conn.peer_address[0]}:{conn.peer_address[1]}")
                try:
                    return run_session(conn, role, args)
                finally:
                    stop_rejecting.set()
        conn = connect(args.host, args.port, retries=args.connect_retries)
        say(f"CONNECTED to {conn.peer_address[0]}:{conn.peer_address[1]} from {conn.local_address[0]}:{conn.local_address[1]}")
        return run_session(conn, role, args)
    except (NetError, ValueError) as exc:
        say(f"ERROR: {exc}")
        return 1
    except KeyboardInterrupt:
        say("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())

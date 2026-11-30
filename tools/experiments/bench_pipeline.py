"""PM-1..PM-4: per-stage time, configuration comparison, throughput and size overhead.

Isolated harness (no network for PM-1/2/4; localhost TCP for PM-3b). Three configurations:
  plaintext : framing only (header + PCM), no encryption           -- baseline, harness only
  aes_only  : AES-256-GCM over raw PCM (640 + 16 B), no classical  -- benchmark harness only
  full      : L0 encoding -> L1 Affine25 -> L2 Playfair5 -> L3 AES-256-GCM (the application pipeline)
Synthetic speech-like PCM (deterministic), 16 kHz mono int16, 20 ms frames, throwaway keys.
Each run: W warm-up frames (discarded) + N timed frames; R runs; timing with perf_counter_ns;
the garbage collector is disabled during timed loops. Every frame is checked to round-trip exactly.

  .venv\\Scripts\\python.exe tools\\experiments\\bench_pipeline.py [--frames 3000 --runs 5 --warmup 100]
"""

from __future__ import annotations

import argparse
import gc
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import handshake_plain, handshake_secure, loopback_pair, run_dir, write_csv, write_meta  # noqa: E402

from securevoice.app.secure_session import codec_for_role  # noqa: E402
from securevoice.app.voice_link import VoiceLink  # noqa: E402
from securevoice.audio import AudioFormat, MemorySink, MemorySource  # noqa: E402
from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.crypto.affine25 import Affine25  # noqa: E402
from securevoice.crypto.codec25 import decode_letters, encode_bytes  # noqa: E402
from securevoice.crypto.keys import derive_session_keys, generate_bundle, new_session_salt  # noqa: E402
from securevoice.crypto.playfair5 import Playfair5  # noqa: E402
from securevoice.crypto.protector import GcmProtector  # noqa: E402
from securevoice.net import Role  # noqa: E402
from securevoice.perf.stats import summarize  # noqa: E402
from securevoice.protocol.header import HEADER_SIZE, Direction, FrameHeader, MsgType  # noqa: E402
from securevoice.testing.aes_only import AesOnlyBenchCodec  # noqa: E402  (benchmark harness only)
from securevoice.testing.insecure_plaintext import InsecurePlaintextCodec  # noqa: E402  (harness only)

FMT = AudioFormat()
FRAME_MS = 20.0
NS = time.perf_counter_ns


def frames_of(pcm: bytes) -> list[bytes]:
    c = FMT.bytes_per_chunk
    return [pcm[i:i + c] for i in range(0, len(pcm), c) if len(pcm[i:i + c]) == c]


def make_keys():
    b = generate_bundle()
    keys = derive_session_keys(b.master_key, new_session_salt(), new_session_salt(), os.urandom(8), os.urandom(32))
    ctx = os.urandom(32)
    return b, GcmProtector.for_role(keys, True, ctx), GcmProtector.for_role(keys, False, ctx)


def time_full(frames, tx, rx, aff, pf, seq0):
    out = []
    for i, f in enumerate(frames):
        c0 = NS(); s0 = encode_bytes(f)
        c1 = NS(); s1 = aff.encrypt(s0)
        c2 = NS(); s2 = pf.encrypt_pairs(s1).encode("ascii")
        c3 = NS()
        h = FrameHeader(MsgType.AUDIO, Direction.S2D, b"BENCH001", seq0 + i, 0, len(s2) + 16)
        ct = tx.seal(h, s2)
        c4 = NS(); p2 = rx.open(h, ct)
        c5 = NS(); p1 = pf.decrypt_pairs(p2.decode("ascii"))
        c6 = NS(); p0 = aff.decrypt(p1)
        c7 = NS(); back = decode_letters(p0)
        c8 = NS()
        if back != f:
            raise AssertionError("full pipeline round trip failed")
        out.append({"L0_encode": c1 - c0, "L1_affine_enc": c2 - c1, "L2_playfair_enc": c3 - c2, "L3_aes_seal": c4 - c3,
                    "L3_aes_open": c5 - c4, "L2_playfair_dec": c6 - c5, "L1_affine_dec": c7 - c6, "L0_decode": c8 - c7,
                    "encrypt_total": c4 - c0, "decrypt_total": c8 - c4, "round_trip_total": c8 - c0,
                    "_wire": 4 + HEADER_SIZE + len(ct), "_sizes": (len(f), len(s0), len(s1), len(s2), len(ct))})
    return out


def time_aes(frames, tx, rx, seq0):
    out = []
    for i, f in enumerate(frames):
        h = FrameHeader(MsgType.AUDIO, Direction.S2D, b"BENCH001", seq0 + i, 0, len(f) + 16)
        c0 = NS(); ct = tx.seal(h, f)
        c1 = NS(); back = rx.open(h, ct)
        c2 = NS()
        if back != f:
            raise AssertionError("AES-only round trip failed")
        out.append({"L3_aes_seal": c1 - c0, "L3_aes_open": c2 - c1, "encrypt_total": c1 - c0, "decrypt_total": c2 - c1,
                    "round_trip_total": c2 - c0, "_wire": 4 + HEADER_SIZE + len(ct)})
    return out


def time_plain(frames, seq0):
    out = []
    for i, f in enumerate(frames):
        c0 = NS()
        wire = FrameHeader(MsgType.AUDIO, Direction.S2D, b"BENCH001", seq0 + i, 0, len(f)).pack() + f
        c1 = NS()
        h = FrameHeader.unpack(wire[:HEADER_SIZE])
        back = wire[HEADER_SIZE:HEADER_SIZE + h.payload_len]
        c2 = NS()
        if back != f:
            raise AssertionError("plaintext framing round trip failed")
        out.append({"frame_encode": c1 - c0, "frame_decode": c2 - c1, "encrypt_total": c1 - c0, "decrypt_total": c2 - c1,
                    "round_trip_total": c2 - c0, "_wire": 4 + len(wire)})
    return out


def tcp_throughput(config: str, pcm: bytes, bundle) -> dict:
    """One direction over 127.0.0.1, unpaced, lossless 'block' policy: frames/s end to end."""
    secure = config != "plaintext"
    dest, src = loopback_pair(secure)
    if secure:
        handshake_secure(dest, src, bundle)
        tx_codec = codec_for_role(bundle, Role.SOURCE) if config == "full" else AesOnlyBenchCodec(benchmark_only=True)
        rx_codec = codec_for_role(bundle, Role.DESTINATION) if config == "full" else AesOnlyBenchCodec(benchmark_only=True)
    else:
        tx_codec = rx_codec = InsecurePlaintextCodec(allow_insecure_plaintext=True)
        handshake_plain(dest, src, tx_codec.name)
    sink = MemorySink(FMT)
    t0 = time.perf_counter()
    d = VoiceLink(dest, rx_codec, None, sink, send_policy="block").start()
    a = VoiceLink(src, tx_codec, MemorySource(pcm, FMT), None, send_policy="block").start()
    ok = a.wait_finished(120) and d.wait_finished(120)
    elapsed = time.perf_counter() - t0
    exact = sink.data == pcm
    src.close(); dest.close(); a.close(); d.close()
    n = len(pcm) // FMT.bytes_per_chunk
    return {"config": config, "frames": n, "seconds": round(elapsed, 4), "frames_per_s": round(n / elapsed, 1),
            "pcm_MBps": round(len(pcm) / elapsed / 1e6, 3), "x_realtime": round(n * FRAME_MS / 1000 / elapsed, 2),
            "completed": ok, "byte_exact": exact}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--frames", type=int, default=3000)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=100)
    ap.add_argument("--tcp-runs", type=int, default=5)
    ap.add_argument("--run-id")
    args = ap.parse_args(argv)
    out = run_dir("localhost", "bench_pipeline", args.run_id)
    pcm = syn.speech_like((args.frames + args.warmup) * FRAME_MS / 1000)
    frames = frames_of(pcm)
    warm, timed = frames[:args.warmup], frames[args.warmup:args.warmup + args.frames]
    bundle, tx, rx = make_keys()
    aff, pf = Affine25(bundle.s2d.affine_key), Playfair5(matrix=bundle.s2d.playfair_matrix)
    raw, thr, sizes = [], [], None
    for run in range(1, args.runs + 1):
        for config in ("plaintext", "aes_only", "full"):
            seq0 = run * 1_000_000 + {"plaintext": 0, "aes_only": 100_000, "full": 200_000}[config]
            fn = {"plaintext": lambda fr, s: time_plain(fr, s), "aes_only": lambda fr, s: time_aes(fr, tx, rx, s),
                  "full": lambda fr, s: time_full(fr, tx, rx, aff, pf, s)}[config]
            fn(warm, seq0 + 50_000)
            gc.collect()
            gc.disable()
            t0 = time.perf_counter()
            try:
                res = fn(timed, seq0)
            finally:
                wall = time.perf_counter() - t0
                gc.enable()
            for i, r in enumerate(res):
                for stage, ns in r.items():
                    if not stage.startswith("_"):
                        raw.append({"config": config, "run": run, "frame": i, "stage": stage, "ns": ns})
            proc = sum(r["round_trip_total"] for r in res) / 1e9
            thr.append({"config": config, "run": run, "frames": len(res), "wall_s": round(wall, 4),
                        "processing_s": round(proc, 4), "frames_per_s": round(len(res) / proc, 1),
                        "pcm_MBps": round(len(res) * FMT.bytes_per_chunk / proc / 1e6, 3),
                        "x_realtime": round(len(res) * FRAME_MS / 1000 / proc, 1),
                        "wire_bytes_per_frame": res[0]["_wire"]})
            if config == "full" and sizes is None:
                pcm_b, l0, l1, l2, l3 = res[0]["_sizes"]
                wire = res[0]["_wire"]
                aes_wire = 4 + HEADER_SIZE + FMT.bytes_per_chunk + 16
                plain_wire = 4 + HEADER_SIZE + FMT.bytes_per_chunk
                sizes = [{"stage": s, "bytes_per_frame": b, "ratio_vs_pcm": round(b / pcm_b, 4),
                          "kbit_per_s": round(b * 8 * 1000 / FRAME_MS / 1000, 1)}
                         for s, b in (("PCM input", pcm_b), ("L0 encoding (letters)", l0), ("L1 Affine25", l1),
                                      ("L2 Playfair5 (ASCII)", l2), ("L3 AES-GCM body (+16 B tag)", l3),
                                      ("full: on wire (+32 B header +4 B length)", wire),
                                      ("aes_only: on wire", aes_wire), ("plaintext: on wire", plain_wire))]
    summary = []
    for config in ("plaintext", "aes_only", "full"):
        stages = sorted({r["stage"] for r in raw if r["config"] == config})
        for stage in stages:
            s = summarize(r["ns"] / 1000 for r in raw if r["config"] == config and r["stage"] == stage)
            summary.append({"config": config, "stage": stage, **{k + ("" if k == "n" else "_us"): round(v, 3)
                                                                   if k != "n" else v for k, v in s.items()}})
    tcp = [dict(tcp_throughput(c, pcm[:len(timed) * FMT.bytes_per_chunk], bundle), run=r)
           for r in range(1, args.tcp_runs + 1) for c in ("plaintext", "aes_only", "full")]
    write_csv(out / "frames_raw.csv", raw, ["config", "run", "frame", "stage", "ns"])
    write_csv(out / "stage_summary.csv", summary)
    write_csv(out / "throughput_cpu.csv", thr)
    write_csv(out / "sizes.csv", sizes)
    write_csv(out / "throughput_tcp_localhost.csv", tcp)
    write_meta(out, experiment="bench_pipeline", frames_per_run=len(timed), runs=args.runs, warmup=args.warmup,
               tcp_runs=args.tcp_runs, audio="synthetic speech_like, 16 kHz mono int16, 20 ms frames",
               timer="time.perf_counter_ns", gc="disabled during timed loops", keys="throwaway in-memory bundle")
    full_rt = next(r for r in summary if r["config"] == "full" and r["stage"] == "round_trip_total")
    print(f"bench_pipeline -> {out}")
    print(f"full pipeline round trip per frame: mean {full_rt['mean_us']:.1f} us, p95 {full_rt['p95_us']:.1f} us "
          f"(n={full_rt['n']})")
    for c in ("plaintext", "aes_only", "full"):
        t = [r for r in tcp if r["config"] == c]
        print(f"TCP localhost {c:9}: " + ", ".join(f"{r['frames_per_s']} fps" for r in t)
              + f"; byte-exact {all(r['byte_exact'] for r in t)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

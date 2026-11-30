"""Phase 4 benchmark: per-stage size overhead and time of Affine25 -> Playfair5 -> AES-256-GCM.

Usage: .venv\\Scripts\\python.exe tools\\bench_crypto.py [--seconds 60] [--chunk-ms 20]
Synthetic audio only; a throwaway in-memory key bundle; nothing is written to disk.
"""

from __future__ import annotations

import argparse
import os
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.crypto.affine25 import Affine25  # noqa: E402
from securevoice.crypto.codec25 import decode_letters, encode_bytes  # noqa: E402
from securevoice.crypto.keys import derive_session_keys, generate_bundle, new_session_salt  # noqa: E402
from securevoice.crypto.playfair5 import Playfair5  # noqa: E402
from securevoice.crypto.protector import GcmProtector  # noqa: E402
from securevoice.protocol.header import HEADER_SIZE, Direction, FrameHeader, MsgType  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=60.0)
    ap.add_argument("--chunk-ms", type=int, default=20)
    args = ap.parse_args()
    rate = 16000
    chunk = rate * 2 * args.chunk_ms // 1000
    pcm = syn.speech_like(args.seconds)
    frames = [pcm[i:i + chunk] for i in range(0, len(pcm), chunk)]
    b = generate_bundle()
    aff, pf = Affine25(b.s2d.affine_key), Playfair5(matrix=b.s2d.playfair_matrix)
    keys = derive_session_keys(b.master_key, new_session_salt(), new_session_salt(), os.urandom(8), os.urandom(32))
    ctx = os.urandom(32)
    tx, rx = GcmProtector.for_role(keys, True, ctx), GcmProtector.for_role(keys, False, ctx)

    t = {k: [] for k in ("L0", "L1", "L2", "L3", "L3inv", "L2inv", "L1inv", "L0inv")}
    size = {"PCM": 0, "L0": 0, "L1": 0, "L2": 0, "L3": 0, "wire": 0}
    for seq, f in enumerate(frames):
        c0 = time.perf_counter(); s0 = encode_bytes(f)
        c1 = time.perf_counter(); s1 = aff.encrypt(s0)
        c2 = time.perf_counter(); s2 = pf.encrypt_pairs(s1).encode("ascii")
        c3 = time.perf_counter()
        h = FrameHeader(MsgType.AUDIO, Direction.S2D, b"SESSION1", seq, 0, len(s2) + 16)
        ct = tx.seal(h, s2)
        c4 = time.perf_counter(); p2 = rx.open(h, ct)
        c5 = time.perf_counter(); p1 = pf.decrypt_pairs(p2.decode("ascii"))
        c6 = time.perf_counter(); p0 = aff.decrypt(p1)
        c7 = time.perf_counter(); out = decode_letters(p0)
        c8 = time.perf_counter()
        assert out == f
        for k, (x, y) in zip(t, ((c0, c1), (c1, c2), (c2, c3), (c3, c4), (c4, c5), (c5, c6), (c6, c7), (c7, c8))):
            t[k].append((y - x) * 1000)
        size["PCM"] += len(f); size["L0"] += len(s0); size["L1"] += len(s1); size["L2"] += len(s2)
        size["L3"] += len(ct); size["wire"] += 4 + HEADER_SIZE + len(ct)

    print(f"Python {platform.python_version()} on {platform.platform()}")
    print(f"{args.seconds:g} s synthetic speech-like PCM, 16 kHz mono int16, {args.chunk_ms} ms frames "
          f"({chunk} B), {len(frames)} frames; every frame round-tripped exactly")
    print(f"{'stage':<26}{'bytes':>10}{'x PCM':>8}   {'mean ms/frame':>14}{'p95 ms':>9}")
    rows = [("PCM input", "PCM", None), ("L0 encoding (4 letters/B)", "L0", "L0"), ("L1 Affine25", "L1", "L1"),
            ("L2 Playfair5", "L2", "L2"), ("L3 AES-256-GCM (+16 tag)", "L3", "L3"), ("on wire (+4 len +32 hdr)", "wire", None)]
    for label, sk, tk in rows:
        timing = f"{statistics.mean(t[tk]):>14.4f}{sorted(t[tk])[int(.95 * len(t[tk])) - 1]:>9.4f}" if tk else ""
        print(f"{label:<26}{size[sk]:>10}{size[sk] / size['PCM']:>8.3f}   {timing}")
    for k in ("L3inv", "L2inv", "L1inv", "L0inv"):
        print(f"{'inverse ' + k[:2]:<26}{'':>18}   {statistics.mean(t[k]):>14.4f}{sorted(t[k])[int(.95 * len(t[k])) - 1]:>9.4f}")
    total = sum(sum(v) for v in t.values()) / 1000
    print(f"total crypto time {total * 1000:.1f} ms for {args.seconds:g} s of audio -> {args.seconds / total:.0f}x real time "
          f"(both directions of processing for one stream)")
    print(f"wire bitrate {size['wire'] * 8 / args.seconds / 1000:.1f} kbit/s per direction")


if __name__ == "__main__":
    main()

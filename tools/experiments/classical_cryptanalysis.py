"""CA-1..CA-5: educational cryptanalysis of the CLASSICAL layers alone vs the full AES-256-GCM pipeline.

Offline harness only: synthetic audio, throwaway random keys, nothing touches the network or the relay.
The application never exposes classical-only output; here the classical layers are run directly
(as if AES-GCM were removed) to show what they would leak on their own.

  CA-1 Codebook collapse: per direction, L0 + Affine + Playfair map each 4-bit nibble to one fixed
       letter pair, so the two classical layers together form a 16-entry substitution codebook.
  CA-2 Known-plaintext attack: how many known PCM bytes are needed until all 16 codebook entries are
       seen, after which the whole recording decrypts (byte accuracy).
  CA-3 Ciphertext-only frequency attack: the attacker knows only that the payload is 16-bit little-
       endian PCM speech. Per-position nibble profiles of a TRAINING signal (different synthetic seed)
       are matched to the ciphertext digraph profiles with an optimal assignment (Hungarian method).
  CA-4 Affine alone: exhaustive search over the 475 policy keys and the 2-letter known-plaintext solve.
  CA-5 AES-GCM contrast: byte entropy, chi-square against uniform, and the empirical mutual information
       between each plaintext nibble and the ciphertext symbol at the same position (classical vs GCM).

  .venv\\Scripts\\python.exe tools\\experiments\\classical_cryptanalysis.py [--keys 20 --seconds 60]
"""

from __future__ import annotations

import argparse
import math
import os
import random
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import run_dir, write_csv, write_meta  # noqa: E402

from securevoice.audio import synthetic as syn  # noqa: E402
from securevoice.crypto.affine25 import POLICY_MULTIPLIERS, Affine25, AffineKey, solve_known_plaintext  # noqa: E402
from securevoice.crypto.classical_codec import ClassicalLayers  # noqa: E402
from securevoice.crypto.codec25 import ALPHABET25, encode_bytes  # noqa: E402
from securevoice.crypto.keys import derive_session_keys, new_session_salt, random_classical_params  # noqa: E402
from securevoice.crypto.protector import GcmProtector  # noqa: E402
from securevoice.protocol.header import Direction, FrameHeader, MsgType  # noqa: E402

FRAME = 640
POSITIONS = 4   # nibble position within a 16-bit little-endian sample: lo-byte hi/lo, hi-byte hi/lo


# ---------------------------------------------------------------- helpers
def nibbles(pcm: bytes) -> np.ndarray:
    b = np.frombuffer(pcm, dtype=np.uint8)
    out = np.empty(b.size * 2, dtype=np.uint8)
    out[0::2], out[1::2] = b >> 4, b & 0x0F          # same order as the L0 encoding (high nibble first)
    return out


def from_nibbles(n: np.ndarray) -> bytes:
    return ((n[0::2].astype(np.uint8) << 4) | n[1::2].astype(np.uint8)).tobytes()


def digraphs(text: str) -> list[str]:
    return [text[i:i + 2] for i in range(0, len(text), 2)]


def classical_encrypt(layers: ClassicalLayers, pcm: bytes) -> str:
    return "".join(layers.encrypt(pcm[i:i + FRAME]) for i in range(0, len(pcm), FRAME))


def true_codebook(layers: ClassicalLayers) -> dict[str, int]:
    """digraph -> nibble, read from the layers themselves (ground truth for scoring)."""
    text = layers.encrypt(bytes(range(256)))
    return {d: n for d, n in zip(digraphs(text), nibbles(bytes(range(256))))}


def entropy_bits(counts) -> float:
    c = np.asarray(list(counts), dtype=np.float64)
    p = c[c > 0] / c.sum()
    return float(-(p * np.log2(p)).sum())


def mutual_information(x: np.ndarray, y: np.ndarray) -> float:
    """Empirical I(X;Y) in bits for two aligned symbol sequences."""
    joint = Counter(zip(x.tolist(), y.tolist()))
    n = len(x)
    px, py = Counter(x.tolist()), Counter(y.tolist())
    return sum(c / n * math.log2((c / n) / (px[a] / n * py[b] / n)) for (a, b), c in joint.items())


def hungarian(cost: np.ndarray) -> list[int]:
    """Minimum-cost perfect assignment for a square matrix (Kuhn-Munkres, O(n^3)). Returns col for each row."""
    n = cost.shape[0]
    u, v, p, way = [0.0] * (n + 1), [0.0] * (n + 1), [0] * (n + 1), [0] * (n + 1)
    for i in range(1, n + 1):
        p[0], j0 = i, 0
        minv, used = [math.inf] * (n + 1), [False] * (n + 1)
        while True:
            used[j0] = True
            i0, delta, j1 = p[j0], math.inf, 0
            for j in range(1, n + 1):
                if not used[j]:
                    cur = cost[i0 - 1, j - 1] - u[i0] - v[j]
                    if cur < minv[j]:
                        minv[j], way[j] = cur, j0
                    if minv[j] < delta:
                        delta, j1 = minv[j], j
            for j in range(n + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break
    ans = [0] * n
    for j in range(1, n + 1):
        ans[p[j] - 1] = j - 1
    return ans


def profiles(symbols: np.ndarray, alphabet: list) -> np.ndarray:
    """|alphabet| x POSITIONS matrix: frequency of each symbol at each nibble position."""
    idx = {s: i for i, s in enumerate(alphabet)}
    m = np.zeros((len(alphabet), POSITIONS))
    for pos in range(POSITIONS):
        col = symbols[pos::POSITIONS]
        for s, c in Counter(col.tolist()).items():
            m[idx[s], pos] = c / len(col)
    return m


def frequency_attack(cipher_digraphs: list[str], train_pcm: bytes) -> dict[str, int]:
    alphabet_c = sorted(set(cipher_digraphs))
    fc = profiles(np.array(cipher_digraphs, dtype=object), alphabet_c)
    fp = profiles(nibbles(train_pcm), list(range(16)))
    cost = ((fc[:, None, :] - fp[None, :, :]) ** 2).sum(axis=2)   # |cipher| x 16
    if cost.shape[0] < 16:                                          # pad when not all 16 digraphs occur
        cost = np.vstack([cost, np.full((16 - cost.shape[0], 16), cost.max() + 1)])
    assign = hungarian(cost)
    return {alphabet_c[i]: assign[i] for i in range(len(alphabet_c))}


# ---------------------------------------------------------------- experiments
def run(keys: int, seconds: float, seed: int) -> dict[str, list[dict]]:
    rng = random.Random(seed)
    targets = {"speech_like seed 1": syn.speech_like(seconds, seed=1),
               "chirp 300-3400 Hz": syn.chirp(300, 3400, seconds, amplitude=0.3)}
    train = syn.speech_like(30, seed=2)                       # attacker's prior: a DIFFERENT recording
    rows = {k: [] for k in ("codebook", "known_plaintext", "ciphertext_only", "affine", "aes_contrast", "frequencies")}
    for k in range(1, keys + 1):
        params = random_classical_params()
        layers = ClassicalLayers(params)
        truth = true_codebook(layers)
        for tname, pcm in targets.items():
            text = classical_encrypt(layers, pcm)
            dg = digraphs(text)
            cnt = Counter(dg)
            plain_n = nibbles(pcm)
            if k == 1:   # ranked symbol frequencies for the figure (first key only)
                for rank, (sym, c) in enumerate(cnt.most_common(), start=1):
                    rows["frequencies"].append({"series": f"classical digraphs ({tname})", "rank": rank,
                                                "count": c, "fraction": round(c / len(dg), 6)})
            rows["codebook"].append({"key": k, "target": tname, "distinct_digraphs": len(cnt),
                                     "digraph_entropy_bits": round(entropy_bits(cnt.values()), 4),
                                     "plain_nibble_entropy_bits": round(entropy_bits(Counter(plain_n.tolist()).values()), 4),
                                     "letters_used_of_25": len(set(text))})
            # CA-2 known plaintext from a random offset: bytes until all 16 entries observed
            off = rng.randrange(0, len(pcm) - 4 * FRAME) // 2 * 2
            seen: dict[str, int] = {}
            needed = None
            for i in range(off * 2, len(plain_n)):
                seen.setdefault(dg[i], int(plain_n[i]))
                if len(seen) == 16:
                    needed = (i - off * 2) // 2 + 1
                    break
            acc = None
            if needed is not None:
                rec = np.array([seen[d] for d in dg], dtype=np.uint8)
                acc = float(np.mean(np.frombuffer(from_nibbles(rec), np.uint8) == np.frombuffer(pcm, np.uint8)))
            rows["known_plaintext"].append({"key": k, "target": tname, "known_bytes_needed": needed,
                                            "codebook_complete": needed is not None,
                                            "byte_accuracy_after": None if acc is None else round(acc, 6)})
            # CA-3 ciphertext-only
            guess = frequency_attack(dg, train)
            correct = sum(guess.get(d) == n for d, n in truth.items() if d in guess)
            rec = np.array([guess[d] for d in dg], dtype=np.uint8)
            rec_bytes = from_nibbles(rec)
            byte_acc = float(np.mean(np.frombuffer(rec_bytes, np.uint8) == np.frombuffer(pcm, np.uint8)))
            a = np.frombuffer(rec_bytes, "<i2").astype(np.float64)
            b = np.frombuffer(pcm, "<i2").astype(np.float64)
            corr = float(np.corrcoef(a, b)[0, 1]) if a.std() > 0 and b.std() > 0 else 0.0
            hi_acc = float(np.mean(np.frombuffer(rec_bytes, np.uint8)[1::2] == np.frombuffer(pcm, np.uint8)[1::2]))
            rows["ciphertext_only"].append({"key": k, "target": tname, "codebook_entries_correct": correct,
                                            "byte_accuracy": round(byte_acc, 4), "high_byte_accuracy": round(hi_acc, 4),
                                            "sample_correlation": round(corr, 4)})
        # CA-4 Affine alone: exhaustive search and two-letter solve on a known 2-letter pair
        aff_key = params.affine_key
        aff = Affine25(aff_key)
        p_text = encode_bytes(targets["speech_like seed 1"][:FRAME])
        c_text = aff.encrypt(p_text)
        t0 = time.perf_counter()
        hits = [(a, b) for a in POLICY_MULTIPLIERS for b in range(25)
                if Affine25(AffineKey(a, b)).encrypt(p_text[:40]) == c_text[:40]]
        search_ms = (time.perf_counter() - t0) * 1000
        x = [(p_text[i], c_text[i]) for i in range(len(p_text))]
        pair = next(((x[0], x[j]) for j in range(1, len(x))
                     if (ALPHABET25.index(x[0][0]) - ALPHABET25.index(x[j][0])) % 5), None)
        solved = solve_known_plaintext(pair[0][0], pair[0][1], pair[1][0], pair[1][1]) if pair else None
        rows["affine"].append({"key": k, "keys_tried": len(POLICY_MULTIPLIERS) * 25, "matching_keys": len(hits),
                               "true_key_found": (aff_key.a, aff_key.b) in hits, "search_ms": round(search_ms, 3),
                               "two_letter_solve_correct": solved is not None and (solved.a, solved.b) == (aff_key.a, aff_key.b)})
    # CA-5 AES-GCM contrast on the full pipeline (one key per run of keys, first target)
    for k in range(1, keys + 1):
        params = random_classical_params()
        layers = ClassicalLayers(params)
        sk = derive_session_keys(os.urandom(32), new_session_salt(), new_session_salt(), os.urandom(8), os.urandom(32))
        tx = GcmProtector.for_role(sk, True, os.urandom(32))
        pcm = targets["speech_like seed 1"][: int(min(seconds, 10) * 32000)]
        cls_text, gcm_body = [], bytearray()
        for i, off in enumerate(range(0, len(pcm), FRAME)):
            t = layers.encrypt(pcm[off:off + FRAME])
            cls_text.append(t)
            h = FrameHeader(MsgType.AUDIO, Direction.S2D, b"CRYPTANA", i, 0, len(t) + 16)
            gcm_body += tx.seal(h, t.encode("ascii"))[:-16]          # ciphertext part (tag excluded)
        dg = digraphs("".join(cls_text))
        plain_n = nibbles(pcm)
        g = np.frombuffer(bytes(gcm_body), dtype=np.uint8)
        # Like-for-like 16-symbol feature per plaintext nibble: the high nibble of the first GCM byte of the
        # two bytes that carry the same letter pair. (A 65 536-symbol feature would inflate the plug-in MI
        # estimate by ~(16-1)(65536-1)/(2N ln 2) bits of pure small-sample bias.)
        gcm_sym = (g[0::2] >> 4)[: plain_n.size]
        hist = np.bincount(g, minlength=256)
        e = g.size / 256
        bias = (16 - 1) * (16 - 1) / (2 * plain_n.size * math.log(2))   # expected plug-in bias, 16x16 symbols
        if k == 1:
            for rank, c in enumerate(sorted(hist.tolist(), reverse=True), start=1):
                rows["frequencies"].append({"series": "AES-GCM ciphertext bytes (speech_like seed 1)", "rank": rank,
                                            "count": c, "fraction": round(c / g.size, 6)})
        rows["aes_contrast"].append({
            "key": k, "nibbles": int(plain_n.size),
            "classical_symbol_entropy_bits": round(entropy_bits(Counter(dg).values()), 4),
            "gcm_byte_entropy_bits": round(entropy_bits(hist), 5),
            "gcm_chi_square_255dof": round(float(((hist - e) ** 2 / e).sum()), 2),
            "mi_plain_nibble_vs_classical_bits": round(mutual_information(plain_n, np.array(dg, dtype=object)), 4),
            "mi_plain_nibble_vs_gcm_bits": round(mutual_information(plain_n, gcm_sym), 5),
            "mi_expected_bias_bits": round(bias, 5),
            "plain_nibble_entropy_bits": round(entropy_bits(Counter(plain_n.tolist()).values()), 4)})
    return rows


def summarize_rows(rows: dict[str, list[dict]]) -> list[dict]:
    out = []
    for tname in sorted({r["target"] for r in rows["codebook"]}):
        cb = [r for r in rows["codebook"] if r["target"] == tname]
        kp = [r for r in rows["known_plaintext"] if r["target"] == tname]
        co = [r for r in rows["ciphertext_only"] if r["target"] == tname]
        need = sorted(r["known_bytes_needed"] for r in kp if r["known_bytes_needed"] is not None)
        out.append({"target": tname, "keys": len(cb),
                    "distinct_digraphs_min": min(r["distinct_digraphs"] for r in cb),
                    "distinct_digraphs_max": max(r["distinct_digraphs"] for r in cb),
                    "kp_complete_runs": sum(r["codebook_complete"] for r in kp),
                    "kp_bytes_needed_median": need[len(need) // 2] if need else None,
                    "kp_bytes_needed_max": need[-1] if need else None,
                    "kp_byte_accuracy_min": min((r["byte_accuracy_after"] for r in kp if r["byte_accuracy_after"] is not None),
                                                default=None),
                    "co_entries_correct_mean": round(float(np.mean([r["codebook_entries_correct"] for r in co])), 2),
                    "co_entries_correct_min": min(r["codebook_entries_correct"] for r in co),
                    "co_byte_accuracy_mean": round(float(np.mean([r["byte_accuracy"] for r in co])), 4),
                    "co_high_byte_accuracy_mean": round(float(np.mean([r["high_byte_accuracy"] for r in co])), 4),
                    "co_sample_correlation_mean": round(float(np.mean([r["sample_correlation"] for r in co])), 4)})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keys", type=int, default=20)
    ap.add_argument("--seconds", type=float, default=60.0)
    ap.add_argument("--seed", type=int, default=401)
    ap.add_argument("--run-id")
    args = ap.parse_args(argv)
    out = run_dir("localhost", "classical_cryptanalysis", args.run_id)
    t0 = time.monotonic()
    rows = run(args.keys, args.seconds, args.seed)
    for name, r in rows.items():
        write_csv(out / f"{name}.csv", r)
    summ = summarize_rows(rows)
    write_csv(out / "summary.csv", summ)
    write_meta(out, experiment="classical_cryptanalysis", keys=args.keys, seconds=args.seconds, seed=args.seed,
               training_signal="synthetic speech_like seed 2, 30 s (attacker prior)",
               targets=["synthetic speech_like seed 1", "synthetic chirp 300-3400 Hz amplitude 0.3"],
               note="offline harness; classical layers run directly as if AES-GCM were removed; random keys per run",
               elapsed_s=round(time.monotonic() - t0, 1))
    print(f"classical_cryptanalysis -> {out}")
    for s in summ:
        print(s)
    a = rows["aes_contrast"]
    print({k: round(float(np.mean([r[k] for r in a])), 4) for k in a[0] if k != "key"})
    return 0


if __name__ == "__main__":
    sys.exit(main())

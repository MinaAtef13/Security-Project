"""CA-01..CA-04: the Phase 9 classical-cryptanalysis harness (offline, synthetic audio, random keys)."""

import itertools
import random
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "experiments"))

import classical_cryptanalysis as ca  # noqa: E402


def test_ca01_hungarian_assignment_is_optimal():
    """CA-01 — The assignment solver used by the frequency attack finds the optimal matching

    Expected: on 30 random 6x6 cost matrices the Hungarian result equals the brute-force minimum over all
    720 permutations, and it returns a permutation"""
    rng = np.random.default_rng(5)
    for _ in range(30):
        c = rng.random((6, 6))
        a = ca.hungarian(c)
        assert sorted(a) == list(range(6))
        best = min(sum(c[i, p[i]] for i in range(6)) for p in itertools.permutations(range(6)))
        assert abs(sum(c[i, a[i]] for i in range(6)) - best) < 1e-12


def test_ca02_codebook_collapse_and_known_plaintext_break():
    """CA-02 — Classical layers alone form a 16-entry codebook that a few known bytes reveal completely

    Expected: for random keys every target produces exactly 16 distinct aligned digraphs; known plaintext from a
    random offset completes the codebook (fewer bytes in speech than in silence, where only nibble 0 occurs)
    and then decrypts the whole recording byte-exactly"""
    rows = ca.run(keys=2, seconds=5, seed=1)
    assert all(r["distinct_digraphs"] == 16 for r in rows["codebook"])
    for r in rows["known_plaintext"]:
        assert r["codebook_complete"] and r["byte_accuracy_after"] == 1.0
        assert 0 < r["known_bytes_needed"] < 5 * 32000


def test_ca03_frequency_attack_and_aes_gcm_contrast():
    """CA-03 — Ciphertext-only frequency attack vs AES-GCM: classical output leaks everything, GCM nothing measurable

    Expected: with a matched speech prior the attack recovers >= 14 of 16 codebook entries for speech; the
    classical symbol carries all of the plaintext nibble entropy (MI = H), while the AES-GCM symbol's MI is
    below 3x the estimator's expected bias and its byte entropy exceeds 7.99 bits"""
    rows = ca.run(keys=2, seconds=5, seed=2)
    speech = [r for r in rows["ciphertext_only"] if r["target"].startswith("speech")]
    assert all(r["codebook_entries_correct"] >= 14 for r in speech)
    for r in rows["aes_contrast"]:
        assert abs(r["mi_plain_nibble_vs_classical_bits"] - r["plain_nibble_entropy_bits"]) < 1e-3
        assert r["mi_plain_nibble_vs_gcm_bits"] < 3 * r["mi_expected_bias_bits"]
        assert r["gcm_byte_entropy_bits"] > 7.99


def test_ca04_affine_alone_is_broken_by_search_and_two_letters():
    """CA-04 — The Affine layer alone falls to exhaustive search and to two known letters

    Expected: all 475 policy keys are searched, exactly one matches 40 known letters and it is the true key;
    the two-letter algebraic solve returns the true key"""
    random.seed(4)
    rows = ca.run(keys=3, seconds=2, seed=3)["affine"]
    for r in rows:
        assert r["keys_tried"] == 475 and r["matching_keys"] == 1 and r["true_key_found"]
        assert r["two_letter_solve_correct"]

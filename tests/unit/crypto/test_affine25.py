"""CR-02: Affine cipher over Z25."""

import pytest

from securevoice.crypto.affine25 import (
    MODULUS,
    POLICY_MULTIPLIERS,
    VALID_MULTIPLIERS,
    Affine25,
    AffineKey,
    AffineKeyError,
    all_keys,
    modular_inverse,
    solve_known_plaintext,
)
from securevoice.crypto.codec25 import ALPHABET25, encode_bytes


def test_cr02_key_space():
    """CR-02a — Affine key space over Z25

    Expected: Modulus 25; 20 invertible multipliers; 500 keys; 19 policy multipliers (a=1 excluded)"""
    assert MODULUS == 25
    assert VALID_MULTIPLIERS == (1, 2, 3, 4, 6, 7, 8, 9, 11, 12, 13, 14, 16, 17, 18, 19, 21, 22, 23, 24)
    assert len(list(all_keys())) == 500 and len(POLICY_MULTIPLIERS) == 19


def test_cr02_modular_inverse_model():
    """CR-02b — Modular inverse mod 25

    Expected: inverse(7)=18; non-invertible a raises AffineKeyError; a*inv(a) = 1 mod 25 for every valid a"""
    assert modular_inverse(7) == 18  # 7 * 18 = 126 = 5*25 + 1
    for a in VALID_MULTIPLIERS:
        assert (a * modular_inverse(a)) % 25 == 1
    with pytest.raises(AffineKeyError):
        modular_inverse(10)


def test_cr02_worked_vectors_hand_computed():
    """CR-02c — Affine worked vectors (a=7, b=3) computed by hand

    Expected: BFDE -> LOZG and AFFINE -> DOOKNG; decryption inverts both"""
    c = Affine25(AffineKey(7, 3))
    assert c.encrypt("BFDE") == "LOZG"     # B1->10 L, F5->38%25=13 O, D3->24 Z, E4->31%25=6 G
    assert c.encrypt("AFFINE") == "DOOKNG"  # A0->3 D, I8->59%25=9 K, N12->87%25=12 N
    assert c.decrypt("LOZG") == "BFDE" and c.decrypt("DOOKNG") == "AFFINE"


def test_cr02_matches_formula_for_every_key_and_letter():
    """CR-02d — Affine matches E(x)=(a*x+b) mod 25 for all 500 keys and 25 letters

    Expected: Every key is a bijection, matches the formula, and decrypts back to the alphabet"""
    for key in all_keys():
        c = Affine25(key)
        enc = c.encrypt(ALPHABET25)
        for x, ch in enumerate(enc):
            assert ALPHABET25.index(ch) == (key.a * x + key.b) % 25
        assert c.decrypt(enc) == ALPHABET25
        assert len(set(enc)) == 25  # bijection


def test_cr02_preserves_distinct_aligned_pairs():
    """CR-02e — Affine keeps aligned letter pairs distinct

    Expected: No aligned output pair has two identical letters (needed by Playfair without fillers)"""
    text = encode_bytes(bytes(range(256)))
    for a in VALID_MULTIPLIERS:
        out = Affine25(AffineKey(a, 13, allow_shift=True)).encrypt(text)
        assert all(out[i] != out[i + 1] for i in range(0, len(out), 2))


@pytest.mark.parametrize("a,b", [(0, 0), (5, 1), (10, 2), (15, 3), (20, 4), (25, 0), (-1, 0), (7, 25), (7, -1), (1, 4)])
def test_cr02_invalid_keys_rejected(a, b):
    """CR-02f — Invalid Affine parameters are rejected

    Expected: AffineKeyError for non-invertible a, out-of-range a/b, and the policy-excluded a=1"""
    with pytest.raises(AffineKeyError):
        AffineKey(a, b)


def test_cr02_bad_text_rejected_and_redaction():
    """CR-02g — Affine rejects non-alphabet text and redacts keys in repr

    Expected: repr hides the key; letters outside the 25-letter alphabet raise ValueError"""
    c = Affine25(AffineKey(7, 3))
    for bad in ("J", "abc", "A1", "A B"):
        with pytest.raises(ValueError):
            c.encrypt(bad)
    assert "7" not in repr(AffineKey(7, 3)) and "redacted" in repr(c)


def test_cr02_known_plaintext_attack_recovers_key():
    """CR-02h — Known-plaintext attack on Affine (educational)

    Expected: Two known plaintext/ciphertext letters recover the exact key"""
    key = AffineKey(17, 9)
    c = Affine25(key)
    p = "BFDE"
    ct = c.encrypt(p)
    assert solve_known_plaintext(p[0], ct[0], p[1], ct[1]) == key  # x1 - x2 = 1-5 = -4, invertible mod 25

"""CR-03: 5x5 Playfair on aligned pairs (no fillers)."""

import random

import pytest

from securevoice.crypto.codec25 import ALPHABET25
from securevoice.crypto.playfair5 import Playfair5, PlayfairError, matrix_from_keyword


def test_cr03_wikipedia_vector_pre_split():
    # Widely published example (key "playfair example"); the textbook preparation step
    # (TREE -> TR EX ES) is applied by hand because this layer never inserts fillers.
    """CR-03a — Playfair published 'PLAYFAIR EXAMPLE' vector (pre-split digraphs)

    Expected: Matrix rows as published; HIDETHEGOLDINTHETREXESTUMP <-> BMODZBXDNABEKUDMUIXMMOUVIF"""
    pf = Playfair5("playfair example")
    assert pf.rows == ["PLAYF", "IREXM", "BCDGH", "KNOQS", "TUVWZ"]
    assert pf.encrypt_pairs("HIDETHEGOLDINTHETREXESTUMP") == "BMODZBXDNABEKUDMUIXMMOUVIF"
    assert pf.decrypt_pairs("BMODZBXDNABEKUDMUIXMMOUVIF") == "HIDETHEGOLDINTHETREXESTUMP"


def test_cr03_monarchy_rule_examples_and_inverses():
    """CR-03b — Playfair MONARCHY matrix: same-row, same-column and rectangle digraphs

    Expected: Every listed digraph encrypts to its expected value and decrypts back"""
    pf = Playfair5("MONARCHY")
    assert pf.rows == ["MONAR", "CHYBD", "EFGIK", "LPQST", "UVWXZ"]
    cases = {"AR": "RM", "MU": "CM", "HS": "BP", "EA": "IM"}  # row, column, rectangle, rectangle
    for p, c in cases.items():
        assert pf.encrypt_pairs(p) == c and pf.decrypt_pairs(c) == p


def test_cr03_worked_example_matrix_and_pairs():
    """CR-03c — Project worked example (keyword SECURE VOICE) and wrap-around rules

    Expected: LOZG -> MVXK; SR -> ES (row wrap); ST -> VS (column wrap); SZ -> RT (rectangle)"""
    pf = Playfair5("SECUREVOICE")
    assert pf.rows == ["SECUR", "VOIAB", "DFGHK", "LMNPQ", "TWXYZ"]
    assert pf.encrypt_pairs("LOZG") == "MVXK" and pf.decrypt_pairs("MVXK") == "LOZG"
    # explicit rule coverage incl. wrap-around
    assert pf.encrypt_pairs("SR") == "ES"   # same row, R wraps to S
    assert pf.encrypt_pairs("ST") == "VS"   # same column, T wraps to S
    assert pf.encrypt_pairs("SZ") == "RT"   # rectangle corners


def test_cr03_bijection_on_all_600_pairs_for_random_matrices():
    """CR-03d — Playfair is a bijection on all 600 distinct-letter pairs

    Expected: 600 distinct outputs, none with identical letters; all decrypt back"""
    rng = random.Random(25)
    for _ in range(20):
        pf = Playfair5(matrix="".join(rng.sample(ALPHABET25, 25)))
        pairs = [p + q for p in ALPHABET25 for q in ALPHABET25 if p != q]
        enc = [pf.encrypt_pairs(x) for x in pairs]
        assert len(set(enc)) == 600 and all(e[0] != e[1] for e in enc)
        assert [pf.decrypt_pairs(e) for e in enc] == pairs


def test_cr03_repeated_letter_edge_cases():
    """CR-03e — Playfair repeated-letter handling

    Expected: Repeated letters across pair boundaries round trip; an aligned identical pair raises PlayfairError('identical')"""
    pf = Playfair5("SECUREVOICE")
    for text in ("ABABABAB", "BABA", "AEAEAEAE", "DHDHDHDH"):  # repeated letters ACROSS pairs are fine
        assert pf.decrypt_pairs(pf.encrypt_pairs(text)) == text
    for bad in ("AA", "ABCC", "ZZ"):                         # identical letters WITHIN a pair are rejected
        with pytest.raises(PlayfairError, match="identical"):
            pf.encrypt_pairs(bad)


@pytest.mark.parametrize("bad", ["ABC", "AJ", "ab", "A1"])
def test_cr03_malformed_text(bad):
    """CR-03f — Playfair rejects malformed text

    Expected: PlayfairError for odd length, J, lower case and digits"""
    with pytest.raises(PlayfairError):
        Playfair5("KEY").encrypt_pairs(bad)


def test_cr03_matrix_validation():
    """CR-03g — Playfair keyword/matrix validation

    Expected: J merges into I; invalid keywords and matrices raise PlayfairError; repr redacted"""
    assert matrix_from_keyword("jam") == "IAMBCDEFGHKLNOPQRSTUVWXYZ"  # J merged into I
    for bad in ("ABC", ALPHABET25[:24] + "A", ALPHABET25[:24] + "J"):
        with pytest.raises(PlayfairError):
            Playfair5(matrix=bad)
    with pytest.raises(PlayfairError):
        Playfair5("key123")
    with pytest.raises(PlayfairError):
        Playfair5()
    assert "redacted" in repr(Playfair5("KEY"))

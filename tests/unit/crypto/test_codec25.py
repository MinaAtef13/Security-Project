"""CR-01: L0 binary-to-letter encoding (Σ25, 4 letters per byte)."""

import random

import pytest

from securevoice.crypto.codec25 import (
    ALPHABET25,
    LETTERS_PER_BYTE,
    EncodingError,
    decode_letters,
    encode_bytes,
    nibble_pair,
)


def test_cr01_alphabet_and_nibble_table():
    """CR-01a — 25-letter alphabet and nibble table

    Expected: Alphabet has 25 letters without J; 16 distinct pairs from ABCD x EFGH; table[0..4] and table[15] as specified"""
    assert ALPHABET25 == "ABCDEFGHIKLMNOPQRSTUVWXYZ" and len(ALPHABET25) == 25 and "J" not in ALPHABET25
    table = [nibble_pair(n) for n in range(16)]
    assert table[:5] == ["AE", "AF", "AG", "AH", "BE"] and table[15] == "DH"
    assert len(set(table)) == 16 and all(p[0] in "ABCD" and p[1] in "EFGH" for p in table)


def test_cr01_worked_values():
    """CR-01b — Encoding worked values

    Expected: 0x5C -> BFDE; 0x00 0xFF -> AEAEDHDH; BFDE decodes to 0x5C"""
    assert encode_bytes(b"\x5c") == "BFDE"  # 5 -> (B,F), 12 -> (D,E)
    assert encode_bytes(b"\x00\xff") == "AEAEDHDH"
    assert decode_letters("BFDE") == b"\x5c"


def test_cr01_exhaustive_all_256_byte_values():
    """CR-01c — Lossless encoding of all 256 byte values

    Expected: 1024 letters; 256 distinct 4-letter codes (injective); aligned pairs distinct; decodes back exactly"""
    data = bytes(range(256))
    text = encode_bytes(data)
    assert len(text) == LETTERS_PER_BYTE * 256
    assert len({text[i:i + 4] for i in range(0, len(text), 4)}) == 256  # injective
    assert all(text[i] != text[i + 1] for i in range(0, len(text), 2))  # aligned pairs distinct
    assert decode_letters(text) == data


@pytest.mark.parametrize("n", [0, 1, 2, 3, 640, 4096, 65536])
def test_cr01_random_pcm_round_trip_and_overhead(n):
    """CR-01d — Encoding round trip for empty and seeded random PCM of several sizes

    Expected: Output length 4n; decode(encode(x)) == x, including n = 0"""
    data = random.Random(1000 + n).randbytes(n)  # seeded: reproducible test data
    text = encode_bytes(data)
    assert len(text) == 4 * n
    assert decode_letters(text) == data


@pytest.mark.parametrize("bad,why", [
    ("ABC", "multiple of 4"),
    ("AEAJ", "outside"),       # J is not in the alphabet
    ("aeae", "outside"),       # lowercase
    ("AE1E", "outside"),
    ("EAAE", "invalid pair"),  # first letter must be A-D
    ("AAAE", "invalid pair"),  # second letter must be E-H
    ("AEZZ", "invalid pair"),
])
def test_cr01_malformed_text_rejected(bad, why):
    """CR-01e — Malformed encoded text is rejected

    Expected: EncodingError with the stated reason (length, outside alphabet, invalid pair)"""
    with pytest.raises(EncodingError, match=why):
        decode_letters(bad)


def test_cr01_type_checks():
    """CR-01f — Encoder/decoder type checks

    Expected: TypeError for wrong input types; valid strings round trip; bad text raises EncodingError"""
    with pytest.raises(TypeError):
        encode_bytes("text")
    with pytest.raises(TypeError):
        decode_letters(b"AEAE")
    rng = random.Random(1)
    for _ in range(50):  # random 4-letter strings decode only if they are valid encodings
        s = "".join(rng.choice(ALPHABET25) for _ in range(4))
        valid = s[0] in "ABCD" and s[1] in "EFGH" and s[2] in "ABCD" and s[3] in "EFGH"
        if valid:
            assert encode_bytes(decode_letters(s)) == s
        else:
            with pytest.raises(EncodingError):
                decode_letters(s)

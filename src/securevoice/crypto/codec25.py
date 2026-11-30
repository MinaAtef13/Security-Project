"""L0: lossless binary-to-letter ENCODING (a fixed public convention, not a cipher).

Alphabet (shared by all classical layers): Σ25 = ABCDEFGHIKLMNOPQRSTUVWXYZ (no J).
Each byte p -> high nibble, low nibble; each nibble n (0..15) -> the pair
    ( "ABCD"[n // 4], "EFGH"[n % 4] )
so every byte becomes 4 letters (4x overhead) and every aligned pair has two
DIFFERENT letters (first from ABCD, second from EFGH) - which is exactly what
lets the later Playfair layer run without filler letters.

Inverse validation: length multiple of 4, every symbol in Σ25, and every
aligned pair must be (one of ABCD, one of EFGH).
"""

from __future__ import annotations

ALPHABET25 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
FIRST, SECOND = "ABCD", "EFGH"
LETTERS_PER_BYTE = 4
_ALPHA_SET = frozenset(ALPHABET25)


class EncodingError(ValueError):
    """Letter text is not a valid L0 encoding."""


def nibble_pair(n: int) -> str:
    if not 0 <= n <= 15:
        raise ValueError("nibble must be 0..15")
    return FIRST[n // 4] + SECOND[n % 4]


_ENC = tuple(nibble_pair(b >> 4) + nibble_pair(b & 0x0F) for b in range(256))
_DEC4 = {quad: b for b, quad in enumerate(_ENC)}
_PAIR_TO_NIBBLE = {nibble_pair(n): n for n in range(16)}


def encode_bytes(data: bytes | bytearray | memoryview) -> str:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return "".join(map(_ENC.__getitem__, bytes(data)))


def decode_letters(text: str) -> bytes:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if len(text) % LETTERS_PER_BYTE:
        raise EncodingError(f"length {len(text)} is not a multiple of {LETTERS_PER_BYTE}")
    if not _ALPHA_SET.issuperset(text):
        bad = sorted(set(text) - _ALPHA_SET)
        raise EncodingError(f"symbols outside the 25-letter alphabet: {bad[:5]}")
    out = bytearray(len(text) // LETTERS_PER_BYTE)
    for i in range(0, len(text), LETTERS_PER_BYTE):
        quad = text[i:i + LETTERS_PER_BYTE]
        b = _DEC4.get(quad)
        if b is None:
            for j in (0, 2):
                if quad[j:j + 2] not in _PAIR_TO_NIBBLE:
                    raise EncodingError(
                        f"invalid pair {quad[j:j + 2]!r} at position {i + j}: expected one of ABCD then one of EFGH"
                    )
        out[i // LETTERS_PER_BYTE] = b
    return bytes(out)

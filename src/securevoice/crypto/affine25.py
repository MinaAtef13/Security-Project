"""L1: Affine cipher over Z25 (EDUCATIONAL; not a security control).

Textbook Affine works over Z26. SecureVoice shares one 25-letter alphabet
(no J) across all classical layers, so the modulus is m = 25:

    E(x) = (a*x + b) mod 25            gcd(a, 25) = 1, 0 <= b < 25
    D(y) = a^-1 * (y - b) mod 25       a * a^-1 = 1 (mod 25)

Z25* has phi(25) = 20 units (a not divisible by 5): key space 20 * 25 = 500.
a = 1 is a pure shift (Caesar); SecureVoice key policy rejects it (475 keys).
Because E is a bijection, distinct letters stay distinct.
"""

from __future__ import annotations

from math import gcd
from typing import Iterator

from .codec25 import ALPHABET25

MODULUS = 25
VALID_MULTIPLIERS: tuple[int, ...] = tuple(a for a in range(1, MODULUS) if gcd(a, MODULUS) == 1)
POLICY_MULTIPLIERS: tuple[int, ...] = tuple(a for a in VALID_MULTIPLIERS if a != 1)
_INDEX = {c: i for i, c in enumerate(ALPHABET25)}
_ALPHA_SET = frozenset(ALPHABET25)


class AffineKeyError(ValueError):
    pass


def modular_inverse(a: int, m: int = MODULUS) -> int:
    if gcd(a, m) != 1:
        raise AffineKeyError(f"{a} has no inverse modulo {m}")
    return pow(a, -1, m)


class AffineKey:
    """Immutable (a, b). repr() is redacted so keys never reach logs."""

    __slots__ = ("a", "b")

    def __init__(self, a: int, b: int, *, allow_shift: bool = False) -> None:
        for v in (a, b):
            if not isinstance(v, int) or isinstance(v, bool):
                raise AffineKeyError("a and b must be integers")
        if not 0 < a < MODULUS or gcd(a, MODULUS) != 1:
            raise AffineKeyError("a must be in 1..24 and invertible modulo 25 (not a multiple of 5)")
        if a == 1 and not allow_shift:
            raise AffineKeyError("a = 1 degenerates to a shift cipher and is not allowed by key policy")
        if not 0 <= b < MODULUS:
            raise AffineKeyError("b must be in 0..24")
        object.__setattr__(self, "a", a)
        object.__setattr__(self, "b", b)

    def __setattr__(self, *_):
        raise AttributeError("AffineKey is immutable")

    @property
    def a_inverse(self) -> int:
        return modular_inverse(self.a)

    def __eq__(self, other) -> bool:
        return isinstance(other, AffineKey) and (self.a, self.b) == (other.a, other.b)

    def __hash__(self) -> int:
        return hash((self.a, self.b))

    def __repr__(self) -> str:
        return "AffineKey(<redacted>)"


def all_keys() -> Iterator[AffineKey]:
    """All 500 keys (including shifts) - for brute-force demonstrations."""
    for a in VALID_MULTIPLIERS:
        for b in range(MODULUS):
            yield AffineKey(a, b, allow_shift=True)


def _check(text: str) -> None:
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if not _ALPHA_SET.issuperset(text):
        raise ValueError("Affine25 input must use only ABCDEFGHIKLMNOPQRSTUVWXYZ (no J, uppercase)")


class Affine25:
    def __init__(self, key: AffineKey) -> None:
        if not isinstance(key, AffineKey):
            raise TypeError("key must be AffineKey")
        self.key = key
        image = "".join(ALPHABET25[(key.a * x + key.b) % MODULUS] for x in range(MODULUS))
        self._enc = str.maketrans(ALPHABET25, image)
        self._dec = str.maketrans(image, ALPHABET25)

    def encrypt(self, plaintext: str) -> str:
        _check(plaintext)
        return plaintext.translate(self._enc)

    def decrypt(self, ciphertext: str) -> str:
        _check(ciphertext)
        return ciphertext.translate(self._dec)

    def __repr__(self) -> str:
        return "Affine25(<redacted>)"


def solve_known_plaintext(p1: str, c1: str, p2: str, c2: str) -> AffineKey:
    """Recover (a, b) from two known letter pairs (shows why Affine is weak).

    a = (y1 - y2)(x1 - x2)^-1 mod 25,  b = y1 - a*x1 mod 25; needs x1 - x2 not divisible by 5.
    """
    x1, y1, x2, y2 = (_INDEX[c] for c in (p1, c1, p2, c2))
    a = ((y1 - y2) * modular_inverse((x1 - x2) % MODULUS)) % MODULUS
    b = (y1 - a * x1) % MODULUS
    return AffineKey(a, b, allow_shift=True)

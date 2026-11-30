"""L2: standard 5x5 Playfair digraph substitution on ALIGNED PAIRS (EDUCATIONAL).

Matrix: keyword letters (uppercase, J merged into I, duplicates removed) then
the rest of ABCDEFGHIKLMNOPQRSTUVWXYZ, row by row: 25 unique symbols.

For a pair (p, q), p != q, positions (r1, c1), (r2, c2), indices mod 5:
    same row:     E = (M[r1][c1+1], M[r2][c2+1])     D = (M[r1][c1-1], M[r2][c2-1])
    same column:  E = (M[r1+1][c1], M[r2+1][c2])     D = (M[r1-1][c1], M[r2-1][c2])
    rectangle:    E = (M[r1][c2],   M[r2][c1])       D = same (self-inverse)

No filler insertion/removal: input must already be aligned pairs of DISTINCT
letters (guaranteed by L0 + Affine). E is a bijection on the 600 ordered
pairs of distinct letters, so length is preserved and inversion is exact.
"""

from __future__ import annotations

from typing import Optional

from .codec25 import ALPHABET25

SIZE = 5
_ALPHA_SET = frozenset(ALPHABET25)


class PlayfairError(ValueError):
    pass


def matrix_from_keyword(keyword: str) -> str:
    if not isinstance(keyword, str):
        raise PlayfairError("keyword must be a string")
    cleaned = keyword.upper().replace("J", "I")
    if any(not (ch.isascii() and (ch.isalpha() or ch == " ")) for ch in cleaned):
        raise PlayfairError("keyword may contain only letters A-Z and spaces")
    order: list[str] = []
    for ch in cleaned.replace(" ", "") + ALPHABET25:
        if ch not in order:
            order.append(ch)
    return "".join(order)


def validate_matrix(matrix: str) -> str:
    if not isinstance(matrix, str) or len(matrix) != SIZE * SIZE:
        raise PlayfairError("matrix must be 25 symbols")
    if set(matrix) != _ALPHA_SET:
        raise PlayfairError("matrix must contain each of ABCDEFGHIKLMNOPQRSTUVWXYZ exactly once")
    return matrix


class Playfair5:
    def __init__(self, keyword: Optional[str] = None, *, matrix: Optional[str] = None) -> None:
        if (keyword is None) == (matrix is None):
            raise PlayfairError("give exactly one of keyword or matrix")
        self.matrix = validate_matrix(matrix if matrix is not None else matrix_from_keyword(keyword))
        m = [self.matrix[r * SIZE:(r + 1) * SIZE] for r in range(SIZE)]
        pos = {ch: divmod(i, SIZE) for i, ch in enumerate(self.matrix)}
        self._enc: dict[str, str] = {}
        self._dec: dict[str, str] = {}
        for p in ALPHABET25:
            r1, c1 = pos[p]
            for q in ALPHABET25:
                if p == q:
                    continue
                r2, c2 = pos[q]
                if r1 == r2:
                    e = m[r1][(c1 + 1) % SIZE] + m[r2][(c2 + 1) % SIZE]
                elif c1 == c2:
                    e = m[(r1 + 1) % SIZE][c1] + m[(r2 + 1) % SIZE][c2]
                else:
                    e = m[r1][c2] + m[r2][c1]
                self._enc[p + q] = e
                self._dec[e] = p + q
        if len(self._dec) != 600:  # pragma: no cover - mathematical invariant
            raise AssertionError("Playfair map is not a bijection")

    @property
    def rows(self) -> list[str]:
        return [self.matrix[r * SIZE:(r + 1) * SIZE] for r in range(SIZE)]

    @staticmethod
    def _pairs(text: str) -> list[str]:
        if not isinstance(text, str):
            raise TypeError("text must be str")
        if len(text) % 2:
            raise PlayfairError("text length must be even (aligned pairs, no fillers)")
        if not _ALPHA_SET.issuperset(text):
            raise PlayfairError("text must use only ABCDEFGHIKLMNOPQRSTUVWXYZ (no J, uppercase)")
        pairs = [text[i:i + 2] for i in range(0, len(text), 2)]
        for i, pr in enumerate(pairs):
            if pr[0] == pr[1]:
                raise PlayfairError(f"pair {i} has identical letters {pr!r}; Playfair is undefined for it")
        return pairs

    def encrypt_pairs(self, text: str) -> str:
        return "".join(map(self._enc.__getitem__, self._pairs(text)))

    def decrypt_pairs(self, text: str) -> str:
        return "".join(map(self._dec.__getitem__, self._pairs(text)))

    def __repr__(self) -> str:
        return "Playfair5(<redacted>)"

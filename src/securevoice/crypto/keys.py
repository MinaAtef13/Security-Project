"""Key material: lab key bundle (out-of-band, endpoints only) and session key derivation.

Bundle (.svkey, JSON text, never committed, never sent over the network):
  - aes_master_key: 256 random bits, provisioned INDEPENDENTLY of the classical settings;
    used only as HKDF input key material.
  - classical.s2d / classical.d2s: Affine (a, b) + Playfair keyword per direction
    (educational parameters; validated; the two directions must differ).
  - fingerprint: public check value (detects copy errors; reveals nothing usable).

Session keys (RFC 5869 HKDF-SHA256, separate info labels = separate contexts):
  salt = salt_S (16 B) || salt_D (16 B), fresh random per session from each side
  K_dir = HKDF(master, salt, "SecureVoice v2|AES-256-GCM|<dir>|" || session_id || transcript_hash, 32)
Fresh salts => fresh keys every session, so the seq-based nonce never repeats
under a key, including after restarts.

Trust model: whoever holds the bundle can decrypt and impersonate either
endpoint. NO forward secrecy: if a bundle leaks, recorded sessions can be
decrypted (salts travel in clear).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .affine25 import POLICY_MULTIPLIERS, AffineKey
from .codec25 import ALPHABET25
from .playfair5 import matrix_from_keyword

MASTER_KEY_SIZE = 32
SALT_SIZE = 16
BUNDLE_FORMAT = "SECUREVOICE-KEY-BUNDLE"
BUNDLE_VERSION = 2
NONCE_PREFIX = {"s2d": b"S2D:", "d2s": b"D2S:"}


class KeyBundleError(ValueError):
    pass


@dataclass(frozen=True, repr=False)
class ClassicalParams:
    affine_a: int
    affine_b: int
    playfair_keyword: str

    def __post_init__(self) -> None:
        try:
            AffineKey(self.affine_a, self.affine_b)
            matrix_from_keyword(self.playfair_keyword)
        except ValueError as exc:
            raise KeyBundleError(f"invalid classical parameters: {exc}") from exc

    @property
    def affine_key(self) -> AffineKey:
        return AffineKey(self.affine_a, self.affine_b)

    @property
    def playfair_matrix(self) -> str:
        return matrix_from_keyword(self.playfair_keyword)

    def canonical(self) -> bytes:
        return f"affine25:a={self.affine_a},b={self.affine_b};playfair5:{self.playfair_matrix}".encode("ascii")

    def __repr__(self) -> str:
        return "ClassicalParams(<redacted>)"


@dataclass(frozen=True, repr=False)
class KeyBundle:
    master_key: bytes
    s2d: ClassicalParams
    d2s: ClassicalParams

    def __post_init__(self) -> None:
        if not isinstance(self.master_key, (bytes, bytearray)) or len(self.master_key) != MASTER_KEY_SIZE:
            raise KeyBundleError("AES master key must be 32 bytes")
        if self.s2d.canonical() == self.d2s.canonical():
            raise KeyBundleError("the two directions must use different classical parameters")

    def classical_fingerprint(self) -> bytes:
        """32-byte digest of BOTH directions' classical settings (sent only inside AES-GCM CONFIRM)."""
        return hashlib.sha256(b"SecureVoice classical v2|" + self.s2d.canonical() + b"|" + self.d2s.canonical()).digest()

    @property
    def fingerprint(self) -> str:
        """Public 64-bit check value for comparing bundles by eye; reveals no key material."""
        d = hashlib.sha256(b"SecureVoice bundle fingerprint v2|" + bytes(self.master_key) + self.classical_fingerprint())
        h = d.hexdigest()[:16].upper()
        return "-".join(h[i:i + 4] for i in range(0, 16, 4))

    def params_for(self, direction: str) -> ClassicalParams:
        if direction not in ("s2d", "d2s"):
            raise ValueError("direction must be 's2d' or 'd2s'")
        return self.s2d if direction == "s2d" else self.d2s

    def __repr__(self) -> str:
        return "KeyBundle(<redacted>)"


def random_classical_params() -> ClassicalParams:
    letters = list(ALPHABET25)
    for i in range(len(letters) - 1, 0, -1):  # Fisher-Yates with a CSPRNG
        j = secrets.randbelow(i + 1)
        letters[i], letters[j] = letters[j], letters[i]
    return ClassicalParams(secrets.choice(POLICY_MULTIPLIERS), secrets.randbelow(25), "".join(letters))


def generate_bundle(s2d: ClassicalParams | None = None, d2s: ClassicalParams | None = None) -> KeyBundle:
    s2d = s2d or random_classical_params()
    while True:
        other = d2s or random_classical_params()
        if other.canonical() != s2d.canonical() or d2s is not None:
            break
    return KeyBundle(secrets.token_bytes(MASTER_KEY_SIZE), s2d, other)


def _params_json(p: ClassicalParams) -> dict:
    return {"affine_a": p.affine_a, "affine_b": p.affine_b, "playfair_keyword": p.playfair_keyword}


def save_bundle(path: str | os.PathLike, bundle: KeyBundle, overwrite: bool = False) -> None:
    p = Path(path)
    doc = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "aes_master_key": base64.b64encode(bytes(bundle.master_key)).decode("ascii"),
        "classical": {"s2d": _params_json(bundle.s2d), "d2s": _params_json(bundle.d2s)},
        "fingerprint": bundle.fingerprint,
    }
    data = json.dumps(doc, indent=2) + "\n"
    mode = "w" if overwrite else "x"  # 'x' refuses to overwrite an existing key file
    with open(p, mode, encoding="ascii") as fh:
        fh.write(data)


def load_bundle(path: str | os.PathLike) -> KeyBundle:
    try:
        doc = json.loads(Path(path).read_text(encoding="ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KeyBundleError(f"{path}: not a valid key bundle ({exc})") from exc
    if not isinstance(doc, dict) or doc.get("format") != BUNDLE_FORMAT or doc.get("version") != BUNDLE_VERSION:
        raise KeyBundleError(f"{path}: not a SecureVoice v2 key bundle")
    try:
        master = base64.b64decode(doc["aes_master_key"], validate=True)
        cl = doc["classical"]
        bundle = KeyBundle(
            master,
            ClassicalParams(**{k: cl["s2d"][k] for k in ("affine_a", "affine_b", "playfair_keyword")}),
            ClassicalParams(**{k: cl["d2s"][k] for k in ("affine_a", "affine_b", "playfair_keyword")}),
        )
    except KeyBundleError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise KeyBundleError(f"{path}: malformed key bundle ({exc})") from exc
    if doc.get("fingerprint") != bundle.fingerprint:
        raise KeyBundleError(f"{path}: fingerprint mismatch (file edited or corrupted)")
    return bundle


def new_session_salt() -> bytes:
    return secrets.token_bytes(SALT_SIZE)


@dataclass(frozen=True, repr=False)
class SessionKeys:
    k_s2d: bytes
    k_d2s: bytes

    def __repr__(self) -> str:
        return "SessionKeys(<redacted>)"


def _hkdf(master: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(bytes(master))


def derive_session_keys(master: bytes, salt_s: bytes, salt_d: bytes, session_id: bytes,
                        transcript_hash: bytes) -> SessionKeys:
    if len(master) != MASTER_KEY_SIZE:
        raise ValueError("master key must be 32 bytes")
    if len(salt_s) != SALT_SIZE or len(salt_d) != SALT_SIZE:
        raise ValueError("salts must be 16 bytes")
    if len(session_id) != 8 or len(transcript_hash) != 32:
        raise ValueError("session_id must be 8 bytes and transcript_hash 32 bytes")
    salt = bytes(salt_s) + bytes(salt_d)
    ctx = bytes(session_id) + bytes(transcript_hash)
    k1 = _hkdf(master, salt, b"SecureVoice v2|AES-256-GCM|s2d|" + ctx)
    k2 = _hkdf(master, salt, b"SecureVoice v2|AES-256-GCM|d2s|" + ctx)
    return SessionKeys(k1, k2)

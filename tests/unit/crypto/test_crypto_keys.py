"""CR-05: key bundle provisioning and HKDF session/direction keys."""

import json
import os

import pytest

from securevoice.crypto.keys import (
    ClassicalParams,
    KeyBundle,
    KeyBundleError,
    derive_session_keys,
    generate_bundle,
    load_bundle,
    new_session_salt,
    save_bundle,
)

S2D = ClassicalParams(7, 3, "SECUREVOICE")
D2S = ClassicalParams(11, 5, "CRYPTOGRAPHY LAB")


def test_cr05_bundle_round_trip_and_fingerprints(tmp_path):
    """CR-05a — Key bundle save/load round trip and fingerprints

    Expected: Loaded key and fingerprints equal the saved ones; fingerprint does not reveal key bytes; no overwrite; repr redacted"""
    b = generate_bundle()
    path = tmp_path / "lab.svkey"
    save_bundle(path, b)
    loaded = load_bundle(path)
    assert loaded.master_key == b.master_key and loaded.fingerprint == b.fingerprint
    assert loaded.classical_fingerprint() == b.classical_fingerprint()
    assert len(b.fingerprint) == 19 and b.master_key.hex()[:8].upper() not in b.fingerprint.replace("-", "")
    with pytest.raises(FileExistsError):
        save_bundle(path, generate_bundle())
    assert "redacted" in repr(b) and "redacted" in repr(b.s2d)


def test_cr05_generated_bundles_are_valid_and_independent():
    """CR-05b — Generated key bundles are valid and independent

    Expected: Distinct 32-byte master keys; s2d and d2s parameters differ; a != 1; 25-letter Playfair matrix"""
    a, b = generate_bundle(), generate_bundle()
    assert a.master_key != b.master_key and len(a.master_key) == 32
    assert a.s2d.canonical() != a.d2s.canonical()
    assert a.s2d.affine_a != 1 and len(set(a.s2d.playfair_matrix)) == 25


def test_cr05_classical_fingerprint_changes_with_any_parameter():
    """CR-05c — Classical fingerprint depends on every classical parameter only

    Expected: Same fingerprint for a different AES key; different fingerprint when any classical parameter changes"""
    master = os.urandom(32)
    base = KeyBundle(master, S2D, D2S).classical_fingerprint()
    for s2d in (ClassicalParams(7, 4, "SECUREVOICE"), ClassicalParams(8, 3, "SECUREVOICE"), ClassicalParams(7, 3, "SECUREVOICES X")):
        assert KeyBundle(master, s2d, D2S).classical_fingerprint() != base
    assert KeyBundle(os.urandom(32), S2D, D2S).classical_fingerprint() == base  # independent of the AES key


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d.update(format="OTHER"), "not a SecureVoice"),
    (lambda d: d.update(aes_master_key="AAAA"), "32 bytes"),
    (lambda d: d["classical"]["s2d"].update(affine_a=5), "invalid classical"),
    (lambda d: d["classical"]["s2d"].update(playfair_keyword="key123"), "invalid classical"),
    (lambda d: d["classical"].update(d2s=d["classical"]["s2d"]), "different classical"),
    (lambda d: d.update(fingerprint="0000-0000-0000-0000"), "fingerprint mismatch"),
    (lambda d: d["classical"].pop("d2s"), "malformed"),
])
def test_cr05_bad_bundles_rejected(tmp_path, mutate, msg):
    """CR-05d — Corrupt or invalid key bundles are rejected

    Expected: KeyBundleError with the stated message for each mutation"""
    path = tmp_path / "x.svkey"
    save_bundle(path, KeyBundle(os.urandom(32), S2D, D2S))
    doc = json.loads(path.read_text())
    mutate(doc)
    path.write_text(json.dumps(doc))
    with pytest.raises(KeyBundleError, match=msg):
        load_bundle(path)


def test_cr05_session_keys_separate_contexts():
    """CR-05e — HKDF session keys are deterministic and context-separated

    Expected: Same inputs -> same keys; s2d != d2s; any changed salt/session/transcript gives different keys; bad sizes raise"""
    m, s1, s2, sid, th = os.urandom(32), new_session_salt(), new_session_salt(), os.urandom(8), os.urandom(32)
    k = derive_session_keys(m, s1, s2, sid, th)
    assert k == derive_session_keys(m, s1, s2, sid, th)  # deterministic
    assert k.k_s2d != k.k_d2s and len(k.k_s2d) == 32
    variants = [
        derive_session_keys(m, new_session_salt(), s2, sid, th),   # new salt (restart)
        derive_session_keys(m, s1, s2, os.urandom(8), th),         # new session id
        derive_session_keys(m, s1, s2, sid, os.urandom(32)),       # different transcript (tampered handshake)
        derive_session_keys(os.urandom(32), s1, s2, sid, th),      # different master key
    ]
    assert all(v.k_s2d != k.k_s2d and v.k_d2s != k.k_d2s for v in variants)
    with pytest.raises(ValueError):
        derive_session_keys(m[:16], s1, s2, sid, th)
    assert "redacted" in repr(k)

"""CR-04: AES-256-GCM against official NIST CAVP vectors (gcmtestvectors.zip, SP 800-38D).

Files in tests/vectors/nist/ (see README there). Only cases with Keylen=256,
IVlen=96, Taglen=128 are used, matching SecureVoice's configuration.
"""

from pathlib import Path

import pytest

from securevoice.crypto.aead import TAG_SIZE, AesGcm, InvalidTag, make_nonce

VEC = Path(__file__).resolve().parents[2] / "vectors" / "nist"
ENC_FILE, DEC_FILE = VEC / "gcmEncryptExtIV256.rsp", VEC / "gcmDecrypt256.rsp"


def parse_rsp(path: Path) -> list[dict]:
    params, cases, cur = {}, [], None
    for raw in path.read_text(encoding="ascii").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            k, v = line[1:-1].split("=")
            params[k.strip()] = int(v)
            continue
        if line == "FAIL":
            cur["FAIL"] = True
            continue
        k, v = (s.strip() for s in line.split("=", 1))
        if k == "Count":
            cur = dict(params, Count=int(v))
            cases.append(cur)
        else:
            cur[k] = bytes.fromhex(v)
    return [c for c in cases if (c["Keylen"], c["IVlen"], c["Taglen"]) == (256, 96, 128)]


needs_vectors = pytest.mark.skipif(not (ENC_FILE.exists() and DEC_FILE.exists()),
                                   reason="NIST CAVP GCM vectors not present in tests/vectors/nist")


@needs_vectors
def test_cr04_nist_encrypt_vectors():
    """CR-04a — AES-256-GCM matches NIST CAVP encryption vectors (gcmEncryptExtIV256)

    Expected: At least 100 vectors; CT||Tag equals the NIST value for every 96-bit-IV, 128-bit-tag case"""
    cases = parse_rsp(ENC_FILE)
    assert len(cases) >= 100
    for c in cases:
        out = AesGcm(c["Key"]).encrypt(c["IV"], c["PT"], c["AAD"])
        assert out == c["CT"] + c["Tag"], f"Count {c['Count']} PTlen {c['PTlen']} AADlen {c['AADlen']}"
    print(f"NIST encrypt cases verified: {len(cases)}")


@needs_vectors
def test_cr04_nist_decrypt_vectors_including_fail_cases():
    """CR-04b — AES-256-GCM matches NIST CAVP decryption vectors, including FAIL cases

    Expected: Valid cases decrypt to the NIST plaintext; every FAIL case raises InvalidTag"""
    cases = parse_rsp(DEC_FILE)
    fails = [c for c in cases if c.get("FAIL")]
    assert len(cases) >= 100 and fails
    for c in cases:
        aead = AesGcm(c["Key"])
        if c.get("FAIL"):
            with pytest.raises(InvalidTag):
                aead.decrypt(c["IV"], c["CT"] + c["Tag"], c["AAD"])
        else:
            assert aead.decrypt(c["IV"], c["CT"] + c["Tag"], c["AAD"]) == c["PT"]
    print(f"NIST decrypt cases verified: {len(cases)} ({len(fails)} must-fail)")


def test_cr04_nonce_and_size_rules():
    """CR-04c — Nonce construction and AEAD size rules

    Expected: Nonce = prefix || u64 seq big-endian; bad prefix/seq raise ValueError; tag adds 16 bytes; wrong AAD raises InvalidTag"""
    assert make_nonce(b"S2D:", 1) == b"S2D:" + (1).to_bytes(8, "big")
    for bad in (-1, 2**64):
        with pytest.raises(ValueError):
            make_nonce(b"S2D:", bad)
    with pytest.raises(ValueError):
        AesGcm(bytes(16))  # AES-128 not accepted
    a = AesGcm(bytes(32))
    ct = a.encrypt(bytes(12), b"x" * 5, b"aad")
    assert len(ct) == 5 + TAG_SIZE == 21
    bad = bytearray(ct)
    bad[-1] ^= 1
    with pytest.raises(InvalidTag):
        a.decrypt(bytes(12), bytes(bad), b"aad")

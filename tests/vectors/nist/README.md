# NIST CAVP AES-GCM test vectors

These files are official test vectors from NIST's Cryptographic Algorithm Validation Program (CAVP), for SP 800-38D. They are stored unmodified.

## Where they came from

| Item | Value |
|---|---|
| Source page | https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes |
| Archive URL | https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip |
| Downloaded | 2026-11-29, with the user's approval |
| Archive size | 9,154,174 bytes |
| Archive SHA-256 | F9FC479E134CDE2980B3BB7CDDBCB567B2CD96FD753835243ED067699F26A023 |

The archive itself is not kept in the repository.

## Files extracted

| File | Size | SHA-256 |
|---|---|---|
| `gcmEncryptExtIV256.rsp` | 3,182,939 bytes | 4448B4998C3F58CD9F5542DDF7C573189A721FF3D3AC24CD5177BB4910A787F8 |
| `gcmDecrypt256.rsp` | 3,001,776 bytes | ED318735A517D5A85C82D2846C23DCF56E57A352FB0F0A163D9E7617A7BD12AD |

## How they are used

`tests/unit/crypto/test_aead_nist.py` uses only the cases with Keylen = 256, IVlen = 96 and Taglen = 128. That is the configuration SecureVoice uses.

# SecureVoice Cryptographic Models (v2, implemented in Phase 4)

**The core point.** Modern protection in SecureVoice comes only from correctly used AES-256-GCM: per-session keys, unique nonces, the full 128-bit tag, authenticated metadata, and verification that fails closed. Affine and Playfair are educational layers. They add no meaningful security (see §8).

**What the course requires and what we chose.** The course requires three algorithms combined in sequential layers. The rubric lists Affine and Playfair on p. 2 and AES on p. 3. The following are our engineering choices, not course requirements:
- the layer order;
- the 25-letter encoding;
- the Z25 adaptation of Affine;
- GCM as the AES mode;
- key management.

**Notation.** Σ25 = `ABCDEFGHIKLMNOPQRSTUVWXYZ` (no J), indexed A = 0 … Z = 24 (so I = 8, K = 9). `P` is a PCM byte string.

## 1. L0: binary-to-letter encoding (`crypto/codec25.py`)

L0 is a fixed public convention, **not a cipher**: it has no key.

    pair(n) = ( "ABCD"[⌊n/4⌋], "EFGH"[n mod 4] ),   n ∈ {0..15}
    Enc0(p) = pair(⌊p/16⌋) ‖ pair(p mod 16)        (high nibble, then low nibble)
    Dec0:  reject unless |T| ≡ 0 (mod 4), T ⊂ Σ25, and every aligned pair ∈ {ABCD}×{EFGH};
           n = 4·idx_ABCD(first) + idx_EFGH(second);  p = 16·n_hi + n_lo

**Properties:**
- Enc0 is a bijection from the 256 byte values onto 256 four-letter groups.
- **Every aligned pair has two different letters.**
- Overhead is **4 letters per byte (4×)**.

## 2. L1: Affine cipher over Z25 (`crypto/affine25.py`)

**Adaptation.** The textbook Affine cipher uses Z26. We use the shared 25-letter alphabet, so the modulus is m = 25.

    E1(x) = (a·x + b) mod 25        a ∈ Z25* (gcd(a,25)=1), b ∈ {0..24}
    D1(y) = a⁻¹·(y − b) mod 25      a·a⁻¹ ≡ 1 (mod 25),  a⁻¹ = a^(φ(25)−1) mod 25 (computed with pow(a, -1, 25))

**Key space:**
- φ(25) = 20, so the valid multipliers are a ∈ {1,2,3,4,6,7,8,9,11,12,13,14,16,17,18,19,21,22,23,24}.
- That gives 20 × 25 = **500** keys.
- Key policy rejects a = 1, which is a pure shift, leaving 475 keys.

**Pair distinctness.** E1 is a bijection on Σ25, so distinct letters stay distinct. Aligned pairs therefore stay distinct after L1.

**Known-plaintext attack.** From two letter pairs with x₁ − x₂ not divisible by 5: a = (y₁ − y₂)(x₁ − x₂)⁻¹ mod 25 and b = y₁ − a·x₁ mod 25 (`solve_known_plaintext`).

## 3. L2: standard 5×5 Playfair on aligned pairs (`crypto/playfair5.py`)

**Matrix M.** Keyword letters (uppercase, J→I, duplicates removed), then the rest of Σ25, filled row by row. That gives 25 unique symbols. Let π(s) = (r, c), with indices mod 5.

**Rules** for a pair (p, q) with p ≠ q:

| Case | Encryption E2 | Decryption D2 |
|---|---|---|
| Same row (r₁ = r₂) | (M[r₁][c₁+1], M[r₂][c₂+1]) | (M[r₁][c₁−1], M[r₂][c₂−1]) |
| Same column (c₁ = c₂) | (M[r₁+1][c₁], M[r₂+1][c₂]) | (M[r₁−1][c₁], M[r₂−1][c₂]) |
| Rectangle | (M[r₁][c₂], M[r₂][c₁]) | same rule (self-inverse) |

- **No fillers.** No filler letters are ever inserted or removed. A pair with identical letters is **rejected**, because Playfair is undefined for it; L0 and L1 guarantee it cannot occur.
- **Bijection.** E2 maps the 600 ordered distinct pairs one-to-one, so the length is preserved exactly. Test CR-03 checks this for 20 random matrices.

## 4. L3: AES-256-GCM (`crypto/aead.py`, `crypto/protector.py`)

L3 uses `cryptography.hazmat.primitives.ciphers.aead.AESGCM` (pyca). Neither AES nor GCM is written by hand.

**Encryption** (NIST SP 800-38D, AES from FIPS 197):

    H  = E_K(0¹²⁸);   J0 = IV ‖ 0³¹ ‖ 1                     (96-bit IV)
    C  = GCTR_K(inc32(J0), P)
    S  = GHASH_H(A ‖ 0^v ‖ C ‖ 0^u ‖ [len(A)]64 ‖ [len(C)]64)
    T  = MSB128(GCTR_K(J0, S))

**Authenticated decryption.** Recompute T′. If T′ ≠ T, raise `InvalidTag` and return no plaintext. Otherwise P = GCTR_K(inc32(J0), C).

**Sizes**

| Item | Size |
|---|---|
| AES master key (key bundle) | 256 bit, random, provisioned independently of the classical parameters |
| Session key K_s2d / K_d2s | 256 bit each (HKDF-SHA256, RFC 5869) |
| Session salts | 2 × 128 bit (one from each endpoint, fresh every session) |
| Session id | 64 bit, random (chosen by the source) |
| Nonce (IV) | 96 bit = direction prefix (`S2D:` / `D2S:`, 32 bit) ‖ seq (64 bit) |
| Tag | 128 bit (full) |
| Session frame limit | 2³² frames, after which a new session is required |

**Nonce uniqueness, including after restarts.**
- Every session uses fresh salts from both sides, so its keys are new.
- Within a session, `seq` strictly increases per direction, and each direction has its own key.
- So the pair (key, nonce) never repeats. Nonce reuse would enable forgery (Böck et al., 2016).

**Authenticated metadata (AAD)** = the 32-byte frame header ‖ transcript_hash (32 bytes).
- The header carries: version, message type, direction, flags, session_id, seq, send_time_ms and payload_len.
- The transcript hash binds the suite name, the audio format (rate, channels, chunk_ms), both salts and the session id.
- Changing any of these fails the tag (tests CR-07 and SEC-07).

## 5. Composite model and frame format

**Sender** (direction d, frame number seq):

    L = Enc0(P);  T = E1_{a,b}(L);  U = E2_M(T)               |U| = 4|P|
    F = AES-GCM-Enc_{K_d}(IV = prefix_d ‖ seq, plaintext = ASCII(U), AAD = header ‖ transcript_hash)

**Receiver.** AES first; the classical layers are only ever reached with authenticated data.

    U = AES-GCM-Dec_{K_d}(IV, F, AAD)      → InvalidTag: drop, count, STOP (no classical step, no seq update)
    seq check (must exceed last authenticated seq; else replay/reorder → drop)
    P = Dec0(D1(D2(U)))                     → validates length, alphabet, pair positions

**Wire frame:** `| u32 length | 32-byte header (clear, authenticated) | AES-GCM ciphertext (4·|P|) | tag (16) |`

**Bound.** The body 4·|P| + 16 must not exceed 8192 bytes, so |P| ≤ 2044 bytes per frame. The handshake rejects audio formats that exceed this; for example, 48 kHz stereo with 20 ms chunks gives 3840 B → a 15 376 B body.

**Overhead per stage**, measured by `tools/bench_crypto.py` on 60 s of audio at 16 kHz mono with 20 ms frames:

| Stage | Bytes (60 s) | × PCM | Mean ms / frame |
|---|---|---|---|
| PCM | 1 920 000 | 1.000 | — |
| L0 encoding | 7 680 000 | 4.000 | 0.018 |
| L1 Affine25 | 7 680 000 | 4.000 | 0.016 |
| L2 Playfair5 | 7 680 000 | 4.000 | 0.185 |
| L3 AES-GCM (+16 B tag) | 7 728 000 | 4.025 | 0.004 |
| On wire (+4 B length, +32 B header) | 7 836 000 | **4.081** | — |
| Inverse L3 / L2 / L1 / L0 | — | — | 0.002 / 0.189 / 0.016 / 0.089 |

**Totals:**
- About 0.52 ms of crypto per 20 ms frame for encryption plus decryption, which is **38× faster than real time**.
- Wire bitrate is **1044.8 kbit/s** per direction.

## 6. Session establishment and key confirmation (`app/secure_session.py`)

1. **Source → HELLO (clear).** Sends `{proto: 2, suite: "AFFINE25-PLAYFAIR5-AES256GCM/v1", codec, rate, channels, chunk_ms, salt_S}` in a header carrying the new random session_id.
2. **Destination → HELLO_ACK (clear).** Sends the same fields with salt_D. Both sides compare suite, proto, codec and format. On a mismatch, both abort.
3. **Key derivation.**
   - transcript_hash = SHA-256("SecureVoice v2 transcript|" ‖ session_id ‖ len‖HELLO ‖ len‖HELLO_ACK)
   - K_d = HKDF-SHA256(IKM = master, salt = salt_S ‖ salt_D, info = "SecureVoice v2|AES-256-GCM|d|" ‖ session_id ‖ transcript_hash), for d ∈ {s2d, d2s}
   - The protector is then installed. From here on, **every** message is AES-GCM protected: CONFIRM, AUDIO, PING, PONG and BYE.
4. **Both sides → CONFIRM (sealed).** Content: `"SV-CONFIRM|" ‖ role ‖ transcript_hash ‖ classical_fingerprint`, where classical_fingerprint = SHA-256 over the canonical Affine and Playfair parameters of both directions.
   - **The tag fails:** the AES key differs, or the relay altered HELLO or HELLO_ACK. Both sides abort with "key confirmation failed" (tests SEC-02, SEC-06, IT-05).
   - **The tag verifies but the fingerprint differs:** the classical parameters differ. Both sides abort with "classical parameter mismatch" (test SEC-03).
5. **Confirmation.** Only after both CONFIRMs verify is the channel marked confirmed. `VoiceLink` refuses to start before that, so no audio is accepted earlier.

**What is never sent:** key material. **What the relay can see:** headers, salts, ciphertext. It never sees classical intermediate text.

## 7. Key provisioning, trust assumptions, forward secrecy

**Provisioning**
- `tools/keygen.py new keys/lab.svkey` creates the bundle: a random master key, plus random classical parameters per direction, which may be set explicitly for demos.
- Copy it by USB to the **Source and Destination only**, never to the MITM laptop.
- Compare the printed fingerprint on both endpoints.
- `keys/` and `*.svkey` are git-ignored. Delete lab bundles after use.

**Trust**
- Anyone who holds the bundle can decrypt and impersonate either endpoint.
- The relay is assumed to have no bundle.
- The endpoints, and Windows itself, are trusted.

**No forward secrecy.** Sessions derive their keys only from the long-term bundle plus public salts. If the bundle leaks later, recorded sessions can be decrypted. An authenticated ephemeral key exchange (for example X25519 keyed by the bundle) would add forward secrecy. It is listed as future work and is not implemented.

**Secret hygiene**
- Secret-holding objects print as `<redacted>`.
- Logs contain only metadata and counters.
- The relay never receives classical intermediate output.

## 8. Why the classical layers are weak, and why adding them does not add modern security

1. **Affine has 500 keys.** Brute force is instant, and two known letter pairs give the key directly (§2).
2. **Playfair** has about 25!/25 ≈ 6.2×10²³ effective matrices, yet falls to digraph statistics and heuristic search (Cowan, 2008).
3. **The two layers collapse into a codebook.**
   - L0 produces only 16 distinct aligned pairs (ABCD × EFGH).
   - So within one direction, Playfair∘Affine is a fixed map from the 16 nibble values to 16 digraphs: a **16-entry monoalphabetic codebook** (verified by test CR-06).
   - It is deterministic, with no IV. Frequency analysis breaks it quickly: silence is dominated by the nibbles 0x0 and 0xF.
4. **Cascade argument.**
   - Maurer and Massey (1993) show that a cascade is only guaranteed to be as strong as its *first* cipher.
   - In our design, AES-GCM is the *last* layer, and its keys are independent of the classical parameters. An attacker who could break the whole cascade could break AES-GCM by computing the classical layers themselves. So the cascade is no weaker than AES-GCM, but the classical layers add essentially nothing against a modern attacker.
   - They do cost something: 4× bandwidth and more code.

## 9. Verification (Phase 4 tests)

| Area | Tests |
|---|---|
| Worked vectors | Affine `BFDE`→`LOZG`, `AFFINE`→`DOOKNG` (a=7, b=3; a⁻¹=18); Playfair Wikipedia (pre-split) and MONARCHY pairs; full chain 0x5C → `MVXK` |
| AES-GCM | Official **NIST CAVP** vectors: 375 encryption cases and 375 decryption cases (191 must-fail) at 256/96/128 bits |
| Round trips | All 256 byte values; all 500 Affine keys × 25 letters; 20 random Playfair matrices × 600 pairs; random and synthetic PCM |
| Edge cases | Repeated patterns 0x00, 0xFF, 0x55, 0xAA; identical-letter pairs rejected; malformed text (length, J, lowercase, pair positions) |
| Negative / MITM | Bit flip, header tamper, replay, forged huge-seq frame, forged BYE, wrong AES key, classical mismatch, salt tampering, plaintext peer, oversized format |

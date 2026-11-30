# SecureVoice — Likely instructor questions and short answers

All answers are backed by the repository. The evidence is in brackets.

## Design and cryptography

1. **Why these three algorithms?**
   The course asks for three algorithms in sequential layers. Affine and Playfair are classical ciphers on the course list; AES-256-GCM is a modern authenticated cipher that gives the real protection. [paper §IV, crypto_models.md]

2. **Classical ciphers work on letters. How do you encrypt audio with them?**
   L0 encodes every 4-bit nibble as two letters (`ABCD[n/4]` + `EFGH[n mod 4]`). It is lossless, so 1 byte becomes 4 letters, and it is tested on all 256 byte values. [CR-01]

3. **Why modulo 25 and not 26?**
   Playfair uses a 5×5 square of 25 letters, without J. Using the same 25-letter alphabet for Affine keeps the letters compatible between layers. Affine then needs gcd(a, 25) = 1, which gives 500 keys; we exclude a = 1 (a plain shift), leaving 475. [CR-02]

4. **Playfair normally inserts fillers for doubled letters. What about you?**
   No fillers are needed. Every L0 pair has one letter from {A, B, C, D} and one from {E, F, G, H}, so the two always differ. Affine is a bijection, so they stay different. [paper §IV-A/B, CR-02e]

5. **Why AES-GCM and not AES-CBC?**
   GCM is authenticated encryption. It detects any change to the ciphertext or the header (the header is associated data), so tampered frames are dropped before decoding. CBC alone gives no integrity. [S2, AT-01, AT-02]

6. **How are nonces made, and what if one repeats?**
   The nonce is a 4-byte direction label followed by a 64-bit sequence number, the deterministic construction of SP 800-38D; each direction has its own key. A repeated nonce would allow forgeries, as Böck et al. showed on real TLS servers. Test SEC-13 checks on the wire that no nonce repeats. [S2 §8.2.1, A5, SEC-13]

7. **Do Affine and Playfair add security on top of AES?**
   No, and we measured it. Together with L0 they are a fixed 16-entry codebook:
   - known plaintext: about 41 bytes rebuild it;
   - statistics alone: rebuild it for speech;
   - brute force: covers all Affine keys in about 2 ms.

   A cascade is only guaranteed to be as strong as its first cipher (Maurer and Massey). They are kept for teaching. [CA experiment, paper §VIII-B, A2]

8. **Then why put AES last?**
   The relay and the network see only AES-GCM output. Classical output never leaves the endpoint, and the tag is checked before any classical decoding.

9. **How are keys distributed?**
   A pre-shared key bundle is copied by USB to the two endpoints only. HKDF then derives fresh per-session, per-direction keys from both sides' random salts. A key-confirmation message proves both sides hold the same AES key and classical parameters before audio starts. [S3, SEC-02/03]

10. **Is there forward secrecy?**
    No. A leaked bundle exposes recorded sessions. That is a documented limitation; future work is an X25519 key exchange.

## MITM experiments

11. **What does the passive MITM see?**
    - constant 2612-byte frames, whether speech or silence;
    - ciphertext entropy of about 8 bits per byte;
    - header fields and public handshake fields.

    It never sees keys, audio or classical text. [RL-01, rehearsal]

12. **What can the active MITM do, and what happens?**
    It can drop, delay, replay, reorder, modify or inject frames, and tamper with the handshake. Each one was detected by the endpoints in 20 runs per scenario, and no forged or replayed audio was played. [detection_rates]

13. **Can the relay forge a "goodbye" message to end the call?**
    No. Every message after the handshake is sealed, including BYE; the forged BYE fails authentication. [AT-06, SEC-07..11]

14. **What about replay across sessions?**
    It is rejected: the old session ID fails the session check, and a relabelled frame fails authentication. [SEC-14]

15. **Can you prevent the relay from simply dropping everything?**
    No cryptography can prevent denial of service. We detect and report it: gaps, link loss, and an abort after more than 50 authentication failures.

16. **Did you attack other people's traffic?**
    No. The relay only handles connections that our own Source makes to it on purpose, on explicit private addresses. There is no ARP spoofing and no interception. [lab/relay.py scope checks, RL-02/03]

17. **Why synthetic audio for the cryptanalysis?**
    It is a project rule: classical-only output of real speech is never produced or stored, and synthetic signals make the experiment reproducible.

## Testing and results

18. **How many tests, and what do they cover?**
    224 automated tests pass; 3 hardware tests need a real microphone. They include:
    - the NIST AES-GCM vectors and all 256 byte values;
    - Affine on all 500 keys and the Playfair rules;
    - tamper, replay, wrong-key and nonce-uniqueness checks;
    - 3 processes with 60 s in both directions, the GUI and the offline install.

    [docs/test_report.md]

19. **Is it fast enough for real time?**
    One frame's full round trip takes about 610 µs against a 20 ms budget, so about 33× faster than real time. Playfair dominates because it is pure Python; AES takes a few µs. [PM-1]

20. **How did you measure latency without synchronised clocks?**
    We never subtract two laptops' timestamps:
    - on one machine we use the shared performance counter;
    - on a LAN the Destination echoes each chunk and the Source measures the round trip on its own clock.

    We validated the method: a known 300 ms relay delay was measured as 315 ms. [PM-8, IT-09]

21. **The bandwidth is 1 Mbit/s. Isn't that a lot?**
    Yes. The 4× letter expansion costs bandwidth: 1044.8 kbit/s per direction. A LAN handles it easily; `lan_check` verifies the headroom. A compressed constant-bit-rate codec is future work.

22. **Did the three-laptop test pass?**
    [PENDING — answer only with real evidence.] The procedure, the release package and a localhost rehearsal of the exact topology (3 processes, 60 s both ways, byte-exact) are done; the physical run is NOT RUN until we have evidence.

23. **How do you know all laptops run the same code?**
    Each build has an ID, a hash of the source code, exchanged in the handshake; a mismatch is refused. The release has a SHA-256 manifest checked by `diagnose.py --verify`.

24. **What would you improve first?**
    1. Forward secrecy with X25519.
    2. A compressed constant-bit-rate codec.
    3. Rekeying for long sessions.
    4. Completing the physical evaluation.

25. **What are the main limitations?**
    - the classical layers add no security;
    - no forward secrecy;
    - HELLO is unauthenticated until key confirmation, so setup can be disrupted;
    - metadata remains visible;
    - all measurements so far are localhost.

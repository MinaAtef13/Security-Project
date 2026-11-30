# References, v3: verification status (Phase 9, 2026-11-30)

## Status labels

| Label | Meaning |
|---|---|
| **TEXT** | We read the full text, or the specific sections cited. |
| **ABSTRACT** | We read the publisher's or archive's abstract page. Only claims stated in the abstract are cited. |
| **META** | Bibliographic data confirmed against the DOI registry (Crossref API) or the publisher. Cited only for the paper's well-known main result, which is stated in its title or abstract. |
| **NOT CITED** | Could not be verified well enough; kept here only as a gap. |

In Phase 9 we checked:
- every DOI below against `api.crossref.org/works/<doi>`: title, authors, venue, volume/issue/pages and year;
- the RFCs, NIST standards, the USENIX page, the IACR ePrint page and the ITU summary, through their official pages or documents.

Paywalled publisher pages (Springer, IEEE Xplore, Taylor & Francis) could not be read. Those entries stay at META.

## A. Peer-reviewed academic work

| # | Reference | What we cite it for | Status |
|---|---|---|---|
| A1 | C. E. Shannon, "Communication theory of secrecy systems," *Bell Syst. Tech. J.*, vol. 28, no. 4, pp. 656–715, 1949. doi:10.1002/j.1538-7305.1949.tb00928.x | Foundations of secrecy systems; product ciphers | META (DOI confirmed at Crossref) |
| A2 | U. M. Maurer and J. L. Massey, "Cascade ciphers: The importance of being first," *J. Cryptology*, vol. 6, no. 1, pp. 55–61, 1993. doi:10.1007/BF02620231 | A cascade of ciphers is guaranteed only to be as hard to break as its first cipher (title result) | META |
| A3 | D. A. McGrew and J. Viega, "The security and performance of the Galois/Counter Mode (GCM) of operation," in *Progress in Cryptology – INDOCRYPT 2004*, LNCS 3348, pp. 343–355, 2004. doi:10.1007/978-3-540-30556-9_27 | GCM design and security analysis | META |
| A4 | T. Iwata, K. Ohashi, and K. Minematsu, "Breaking and repairing GCM security proofs," in *Advances in Cryptology – CRYPTO 2012*, LNCS 7417, pp. 31–49, 2012. doi:10.1007/978-3-642-32009-5_3 | The original GCM proofs contained a flaw; corrected bounds are given. In general they are larger than first claimed, and better for 96-bit nonces than for the general case | ABSTRACT (ePrint 2012/438); DOI confirmed |
| A5 | H. Böck, A. Zauner, S. Devlin, J. Somorovsky, and P. Jovanovic, "Nonce-disrespecting adversaries: Practical forgery attacks on GCM in TLS," in *Proc. 10th USENIX Workshop on Offensive Technologies (WOOT '16)*, Austin, TX, 2016 | Repeated GCM nonces observed on real HTTPS servers break connection authenticity | ABSTRACT (usenix.org) |
| A6 | C. V. Wright, L. Ballard, S. E. Coull, F. Monrose, and G. M. Masson, "Spot me if you can: Uncovering spoken phrases in encrypted VoIP conversations," in *Proc. IEEE Symp. Security and Privacy*, 2008, pp. 35–49. doi:10.1109/SP.2008.21 | Packet lengths of encrypted variable-bit-rate speech leak spoken phrases (title result) | META |
| A7 | A. D. Keromytis, "A comprehensive survey of voice over IP security research," *IEEE Commun. Surveys Tuts.*, vol. 14, no. 2, pp. 514–537, 2012. doi:10.1109/SURV.2011.031611.00112 | VoIP threat landscape | META (DOI confirmed at Crossref) |
| A8 | M. J. Cowan, "Breaking short Playfair ciphers with the simulated annealing algorithm," *Cryptologia*, vol. 32, no. 1, pp. 71–83, 2008. doi:10.1080/01611190701743658 | Practical ciphertext-only cryptanalysis of Playfair (title result) | META |
| A9 | K. Ravindra Babu, S. Uday Kumar, A. Vinay Babu, I. V. N. S. Aditya, and P. Komuraiah, "An extension to traditional Playfair cryptographic method," *Int. J. Comput. Appl.*, vol. 17, no. 5, pp. 34–36, 2011. doi:10.5120/2213-2814 | 5×5 Playfair rules and the I/J merge | TEXT |

**Known erratum in A9.** The paper prints `from1972 → CE CM 37 81`, but its own rules give `EC NO 37 81`.

## B. Standards and specifications (technical norms, not research papers)

| # | Standard | What we cite it for | Status |
|---|---|---|---|
| S1 | National Institute of Standards and Technology, *Advanced Encryption Standard (AES)*, FIPS 197-upd1, Nov. 2001, updated May 9, 2023. doi:10.6028/NIST.FIPS.197-upd1 | AES-256: Nk = 8 key words, Nr = 14 rounds; the update makes no technical changes | TEXT (definitions section) |
| S2 | M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, Nov. 2007. doi:10.6028/NIST.SP.800-38D | See the list below | TEXT (§5.2.1, §7.1, §8, §8.2.1, §8.3) |
| S3 | H. Krawczyk and P. Eronen, "HMAC-based extract-and-expand key derivation function (HKDF)," RFC 5869, May 2010 | Extract-then-expand; salt; `info` context binding | TEXT |
| S4 | M. Baugher, D. McGrew, M. Naslund, E. Carrara, and K. Norrman, "The Secure Real-time Transport Protocol (SRTP)," RFC 3711, Mar. 2004 | Replay list / sliding window; the replay list is updated only after authentication (§3.3.2) | TEXT (§3.2.1, §3.3, §3.3.2) |
| S5 | D. McGrew and K. Igoe, "AES-GCM authenticated encryption in the Secure Real-time Transport Protocol (SRTP)," RFC 7714, Dec. 2015 | AES-GCM (128/256) for real-time voice; 12-octet IV from SSRC, ROC and SEQ XOR a salt (§8.1) | TEXT |
| S6 | ITU-T, *One-way transmission time*, Recommendation G.114, May 2003 | A one-way delay of 400 ms should not be exceeded for general network planning (summary). The "150 ms" wording is **not** cited | ABSTRACT (ITU summary page) |

What S2 is cited for:
- for a 96-bit IV, the pre-counter block is J0 = IV ‖ 0^31 ‖ 1, and the tag is T = MSB_t(GCTR_K(J0, S)) with S = GHASH_H(A ‖ 0^v ‖ C ‖ 0^u ‖ [len(A)]64 ‖ [len(C)]64);
- the allowed tag lengths include 128 bits;
- the IV uniqueness requirement: the probability of a repeated IV is at most 2^-32;
- the deterministic IV construction is a fixed field ‖ an invocation field;
- the 2^32-invocation limit (§8.3) applies unless 96-bit deterministic IVs are used.

## C. Textbook

| # | Reference | Status |
|---|---|---|
| T1 | W. Stallings, *Cryptography and Network Security: Principles and Practice*, 8th ed., Pearson | **NOT CITED.** ISBN 978-0-13-576421-3 could not be confirmed (Open Library has no record with that ISBN; the Google Books request was rate-limited). The paper defines Affine itself and cites A9 for Playfair |

## D. Open gaps

| Gap | Current state |
|---|---|
| Peer-reviewed article on the classical Affine cipher | None verified; the Affine cipher is defined in the paper from first principles |
| Audio-encryption survey | IJCI 2025 candidate not verified; NOT CITED |

## Test-vector sources

These are used for testing only and are not cited as academic references.

| Vector | Source and status |
|---|---|
| NIST CAVP `gcmEncryptExtIV256.rsp`, `gcmDecrypt256.rsp` | Official NIST test vectors, unmodified (`tests/vectors/nist/`, SHA-256 hashes in its README) |
| Playfair, key "playfair example": "hide the gold in the tree stump" → `BMODZBXDNABEKUDMUIXMMOUVIF` | Wikipedia / Rosetta Code. Our Playfair has no fillers, so we feed it the pre-split digraphs |
| MONARCHY digraph rules: AR→RM, MU→CM, HS→BP, EA→IM | Quoted in A9 |
| L0 → L1 → L2 worked example, 0x5C → `MVXK` | Hand-computed; see `crypto_models.md`; test CR-06a |

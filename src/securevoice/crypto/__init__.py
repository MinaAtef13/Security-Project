"""Cryptography (Phase 4): Affine25 -> Playfair5 -> AES-256-GCM.

  codec25.py          L0 lossless byte -> 4-letter encoding (convention, not a cipher)
  affine25.py         L1 Affine over Z25 (educational)
  playfair5.py        L2 5x5 Playfair on aligned pairs, no fillers (educational)
  aead.py             L3 AES-256-GCM via pyca/cryptography AESGCM
  keys.py             key bundle (out of band), HKDF session/direction keys
  classical_codec.py  L0+L1+L2 as the audio PayloadCodec
  protector.py        AES-GCM FrameProtector for the message channel

Modern protection comes ONLY from correctly used AES-256-GCM. The classical
layers add no meaningful security (see docs/crypto_models.md).
This package does not import networking, audio or GUI code.
"""

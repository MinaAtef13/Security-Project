"""CS401 SecureVoice: multi-layer encrypted bidirectional voice communication.

Layer order (sender side):
    PCM bytes -> L0 hex-letter encoding -> L1 Affine (Z_26)
              -> L2 Extended Playfair (6x6) -> L3 AES-256-GCM

Affine and Playfair are classical, educational layers. They are NOT modern
security controls; confidentiality and integrity rely on AES-256-GCM.
"""

__version__ = "0.1.0"

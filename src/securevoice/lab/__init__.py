"""Controlled MITM laboratory (application-owned, keyless).

The relay only handles SecureVoice connections that were deliberately pointed
at it, never holds endpoint keys and never sees plaintext or classical-layer
output. It is a simulation tool for the CS401 lab, not an interception tool.
This package must not import securevoice.crypto key material modules
(enforced by tests).
"""

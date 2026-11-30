"""Helpers: run real encrypted endpoints through the LabRelay on 127.0.0.1.

The implementation lives in securevoice.testing.relayrun (shared with the Phase 8 detection-rate
experiment); this module keeps the fixed test audio used by RL/AT tests."""

from __future__ import annotations

from typing import Optional

from securevoice.audio import AudioFormat
from securevoice.audio import synthetic as syn
from securevoice.lab.attacks import AttackSpec
from securevoice.testing.relayrun import CHUNK, RelayRun, chunks_without  # noqa: F401  (re-exported)
from securevoice.testing.relayrun import run_through_relay as _run

FMT = AudioFormat()
UP = syn.speech_like(1)            # 50 chunks of 640 B, source -> destination
DOWN = syn.chirp(300, 3400, 0.4)   # 20 chunks, destination -> source


def run_through_relay(spec: Optional[AttackSpec] = None, timeout: float = 15.0, capture_dir=None) -> RelayRun:
    return _run(spec, UP, DOWN, timeout=timeout, capture_dir=capture_dir)

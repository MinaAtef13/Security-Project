"""AU-05/AU-06: bounded queue and playback buffer behaviour."""

import threading
import time

import pytest

from securevoice.audio import AudioFormatError, BoundedChunkQueue, PlaybackBuffer


def test_au05_queue_drops_oldest_and_counts_overruns():
    """AU-05a — Bounded chunk queue drops the oldest item when full

    Expected: Puts 4 and 5 into a 3-slot queue return False; overruns=2; queue holds items 2,3,4 in order; then empty"""
    q = BoundedChunkQueue(3)
    results = [q.put(bytes([i])) for i in range(5)]
    assert results == [True, True, True, False, False]
    assert q.overruns == 2 and len(q) == 3
    assert [q.get_nowait() for _ in range(3)] == [b"\x02", b"\x03", b"\x04"]
    assert q.get_nowait() is None


def test_au05_get_timeout_and_close_unblocks():
    """AU-05b — Queue get() times out and close() wakes a blocked reader

    Expected: get(timeout) returns None within 1 s; a blocked reader exits with None after close(); a closed queue rejects put()"""
    q = BoundedChunkQueue(2)
    t0 = time.monotonic()
    assert q.get(timeout=0.05) is None
    assert time.monotonic() - t0 < 1.0
    got = []
    t = threading.Thread(target=lambda: got.append(q.get(timeout=5)))
    t.start()
    time.sleep(0.05)
    q.close()
    t.join(2)
    assert not t.is_alive() and got == [None]
    assert q.put(b"x") is False  # closed queue accepts nothing


def test_au05_thread_safety_accounting():
    """AU-05c — Queue accounting under a concurrent producer and consumer

    Expected: consumed + overruns == 2000 items produced; consumed values stay in FIFO order"""
    q = BoundedChunkQueue(8)
    consumed = []

    def consumer():
        while (c := q.get(timeout=0.5)) is not None:
            consumed.append(c)

    t = threading.Thread(target=consumer)
    t.start()
    for i in range(2000):
        q.put(i.to_bytes(2, "little"))
    t.join(5)
    assert len(consumed) + q.overruns == 2000
    values = [int.from_bytes(c, "little") for c in consumed]
    assert values == sorted(values)  # FIFO order preserved


def test_au06_prefill_underrun_and_reprime():
    """AU-06a — Jitter buffer prefill, underrun counting and re-priming

    Expected: Silence while priming (not an underrun); data then played; a short read is padded with silence and counts 1 underrun; buffer re-primes"""
    b = PlaybackBuffer(frame_bytes=2, prefill_bytes=8, max_bytes=20)
    assert b.read(4) == (bytes(4), False)  # priming: silence, not an underrun
    b.write(b"\x01\x00" * 4)  # 8 bytes -> primed
    assert b.read(4) == (b"\x01\x00" * 2, False)
    out, underrun = b.read(6)  # only 4 left
    assert out == b"\x01\x00" * 2 + bytes(2) and underrun and b.underruns == 1
    b.write(b"\x02\x00")  # below prefill again -> silence while re-priming
    assert b.read(2) == (bytes(2), False)


def test_au06_overrun_drops_oldest_frame_aligned():
    """AU-06b — Jitter buffer overrun drops whole oldest frames

    Expected: 2 bytes dropped and overruns=1; remaining data BBCCDD; a misaligned write raises AudioFormatError"""
    b = PlaybackBuffer(frame_bytes=2, prefill_bytes=0, max_bytes=6)
    b.write(b"AABBCC")
    dropped = b.write(b"DD")
    assert dropped == 2 and b.overruns == 1
    assert b.read(6) == (b"BBCCDD", False)
    with pytest.raises(AudioFormatError):
        b.write(b"odd")


def test_au06_end_of_stream_plays_short_tail_without_underrun():
    """AU-06c — Jitter buffer plays a short final tail after end-of-stream

    Expected: Tail plus silence padding returned; underruns stays 0"""
    b = PlaybackBuffer(frame_bytes=2, prefill_bytes=10, max_bytes=20)
    b.write(b"\x05\x00" * 2)  # less than prefill
    b.end_of_stream()
    assert b.read(6) == (b"\x05\x00" * 2 + bytes(2), False)
    assert b.underruns == 0

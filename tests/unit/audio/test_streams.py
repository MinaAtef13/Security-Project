"""AU-08..AU-10: microphone/speaker lifecycle, callbacks, mute, errors (fake backend)."""

import pytest

from securevoice.audio import (
    AudioDeviceError,
    AudioFormat,
    AudioFormatError,
    AudioStateError,
    MicrophoneSource,
    SpeakerSink,
    StreamState,
)

FMT = AudioFormat()  # 640-byte chunks


def test_au08_microphone_lifecycle_is_idempotent(backend):
    """AU-08a — Microphone lifecycle: create, start, stop, restart, close (fake backend)

    Expected: States CREATED->RUNNING->STOPPED->CLOSED; stream opened with 16000 Hz, 320 frames, int16; repeated calls are no-ops; use after close raises"""
    mic = MicrophoneSource(FMT, backend=backend)
    assert mic.state is StreamState.CREATED
    mic.stop()  # stop before start: no-op
    mic.start()
    mic.start()  # second start: no-op
    stream = backend.streams[0]
    assert stream.start_calls == 1 and mic.state is StreamState.RUNNING
    assert stream.kw["samplerate"] == 16000 and stream.kw["blocksize"] == 320 and stream.kw["dtype"] == "int16"
    mic.stop()
    assert mic.state is StreamState.STOPPED and not stream.active
    mic.start()  # restart after stop
    assert stream.start_calls == 2
    mic.close()
    mic.close()  # idempotent
    assert stream.closed and mic.state is StreamState.CLOSED
    with pytest.raises(AudioStateError):
        mic.start()
    assert mic.read_chunk(timeout=0.01) is None and mic.at_end


def test_au08_capture_rechunks_mutes_and_counts(backend, flags):
    """AU-08b — Microphone re-chunks callbacks, mutes to silence and counts overruns

    Expected: Exact 640-byte chunks; half chunk held back; muted chunk is silence; bounded queue drops oldest (overruns=1)"""
    mic = MicrophoneSource(FMT, backend=backend, queue_chunks=2)
    with pytest.raises(AudioStateError):
        mic.read_chunk(0)  # not started
    mic.start()
    s = backend.streams[0]
    s.feed(b"\x01\x00" * 480)  # 960 bytes: 1.5 chunks
    assert mic.read_chunk(0.1) == b"\x01\x00" * 320
    assert mic.read_chunk(0.01) is None  # half chunk still pending
    s.feed(b"\x01\x00" * 160, status=flags(input_overflow=True))
    assert mic.read_chunk(0.1) == b"\x01\x00" * 320 and mic.stats.status_flags == 1
    mic.set_muted(True)
    s.feed(b"\x7f\x7f" * 320)
    assert mic.read_chunk(0.1) == bytes(640)  # muted -> silence, timing kept
    mic.set_muted(False)
    for _ in range(3):
        s.feed(b"\x02\x00" * 320)
    assert mic.stats.overruns == 1 and mic.queued_chunks == 2  # bounded queue dropped oldest
    mic.close()


def test_au09_speaker_prefill_underrun_and_mute(backend, flags):
    """AU-09 — Speaker prefill, underrun, overrun and mute (fake backend)

    Expected: Priming silence, then chunks in order; underrun counted once; 2 overruns; mute outputs silence while draining; bad sizes/state raise"""
    spk = SpeakerSink(FMT, backend=backend, prefill_chunks=2, max_buffer_chunks=4)
    spk.start()
    s = backend.streams[0]
    assert s.kind == "output"
    assert s.pull(640) == bytes(640)  # priming silence
    spk.write_chunk(b"\x03\x00" * 320)
    spk.write_chunk(b"\x04\x00" * 320)
    assert s.pull(640) == b"\x03\x00" * 320
    assert s.pull(640) == b"\x04\x00" * 320
    assert s.pull(640) == bytes(640) and spk.stats.underruns == 1
    for _ in range(6):
        spk.write_chunk(b"\x05\x00" * 320)  # exceeds 4-chunk limit
    assert spk.stats.overruns == 2 and spk.buffered_bytes == 4 * 640
    spk.set_muted(True)
    assert s.pull(640) == bytes(640)  # muted output, buffer still drains
    assert spk.buffered_bytes == 3 * 640
    s.pull(640, status=flags(output_underflow=True))
    assert spk.stats.status_flags == 1
    with pytest.raises(AudioFormatError):
        spk.write_chunk(b"\x00")  # not a whole frame
    spk.close()
    with pytest.raises(AudioStateError):
        spk.write_chunk(bytes(640))


def test_au10_device_lost_sets_error_state(backend):
    """AU-10a — Device lost mid-stream moves the stream to ERROR

    Expected: State ERROR with 'unexpectedly' in last_error; reading raises AudioStateError; close releases the stream"""
    mic = MicrophoneSource(FMT, backend=backend)
    mic.start()
    backend.streams[0].device_lost()
    assert mic.state is StreamState.ERROR and "unexpectedly" in mic.stats.last_error
    with pytest.raises(AudioStateError):
        mic.start()
    mic.close()  # still releases cleanly
    assert backend.streams[0].closed and mic.state is StreamState.CLOSED


def test_au10_start_failures_raise_and_resources_released(backend):
    """AU-10b — Start failures raise AudioDeviceError and release resources

    Expected: AudioDeviceError('device busy'); the backend stream is closed"""
    spk = SpeakerSink(FMT, backend=backend)
    spk._open()
    backend.streams[0].fail_on_start = True
    with pytest.raises(AudioDeviceError, match="device busy"):
        spk.start()
    spk.close()
    assert backend.streams[0].closed
    with pytest.raises(AudioDeviceError):
        SpeakerSink(FMT, device="missing device", backend=backend).start()


def test_au10_context_manager_closes_on_exception(backend):
    """AU-10c — Context manager closes the stream when the body raises

    Expected: RuntimeError propagates; stream closed; state CLOSED"""
    with pytest.raises(RuntimeError):
        with MicrophoneSource(FMT, backend=backend) as mic:
            mic.start()
            raise RuntimeError("boom")
    assert backend.streams[0].closed and mic.state is StreamState.CLOSED


def test_au10_callback_errors_never_escape(backend):
    """AU-10d — Exceptions inside the audio callback are contained

    Expected: callback_errors == 1; nothing propagates into PortAudio"""
    mic = MicrophoneSource(FMT, backend=backend)
    mic.start()
    backend.streams[0].callback(object(), 0, None, None)  # bytes(object()) raises inside
    assert mic.stats.callback_errors == 1
    mic.close()

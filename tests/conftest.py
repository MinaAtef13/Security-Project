"""Suite-wide fixtures: a per-test hang watchdog (stdlib faulthandler, no extra packages)."""

import faulthandler
import os

import pytest

TEST_TIMEOUT_S = int(os.environ.get("SV_TEST_TIMEOUT", "120"))


@pytest.fixture(autouse=True)
def _hang_watchdog():
    """If a single test runs longer than SV_TEST_TIMEOUT (default 120 s), dump every thread's
    stack and abort the run instead of hanging; unfinished tests are then reported NOT RUN."""
    faulthandler.dump_traceback_later(TEST_TIMEOUT_S, exit=True)
    yield
    faulthandler.cancel_dump_traceback_later()

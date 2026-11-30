"""Shared helpers for the Phase 8 experiments (localhost only; synthetic data; throwaway keys).

Results go to results/localhost/<run-id>/<experiment>/ with a meta.json describing the machine,
software and settings. Physical-lab evidence is never written here (results/physical/ is filled
only from evidence the team supplies).
"""

from __future__ import annotations

import csv
import datetime as dt
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from securevoice.app.secure_session import SecureHandshake  # noqa: E402
from securevoice.net import Listener, MessageChannel, ParameterHandshake, Role, connect  # noqa: E402
from securevoice.perf.envinfo import write_meta  # noqa: E402

RESULTS = ROOT / "results"


def run_dir(kind: str, experiment: str, run_id: str | None = None) -> Path:
    if kind not in ("localhost", "physical"):
        raise ValueError("kind must be localhost or physical")
    run_id = run_id or dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = RESULTS / kind / run_id / experiment
    out.mkdir(parents=True, exist_ok=True)
    return out


def write_csv(path: Path, rows: list[dict], fields: list[str] | None = None) -> Path:
    fields = fields or (list(rows[0]) if rows else [])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return path


def read_csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def loopback_pair(secure: bool, ping_interval=None):
    """(destination_channel, source_channel) on 127.0.0.1, started."""
    lst = Listener("127.0.0.1", 0)
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("c", lst.accept(timeout=5, idle_timeout=None)))
    t.start()
    cli = connect("127.0.0.1", lst.port, timeout=5, idle_timeout=None)
    t.join(5)
    lst.close()
    dest = MessageChannel(box["c"], Role.DESTINATION, secure=secure, ping_interval=ping_interval).start()
    src = MessageChannel(cli, Role.SOURCE, secure=secure, ping_interval=ping_interval).start()
    return dest, src


def handshake_secure(dest, src, bundle):
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("d", SecureHandshake(bundle, 16000, 1, 20).perform(dest)))
    t.start()
    out["s"] = SecureHandshake(bundle, 16000, 1, 20).perform(src)
    t.join(10)
    return out


def handshake_plain(dest, src, codec_name):
    params = {"proto": 1, "rate": 16000, "channels": 1, "chunk_ms": 20, "codec": codec_name}
    t = threading.Thread(target=ParameterHandshake(params).perform, args=(dest,))
    t.start()
    ParameterHandshake(params).perform(src)
    t.join(10)


__all__ = ["ROOT", "RESULTS", "run_dir", "write_csv", "read_csv", "write_meta", "loopback_pair",
           "handshake_secure", "handshake_plain"]

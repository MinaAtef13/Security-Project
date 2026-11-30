"""Run the SecureVoice automated test suite and write the test report.

  .venv\\Scripts\\python.exe tools\\run_test_report.py                 (automated suite + 3x timing reruns)
  .venv\\Scripts\\python.exe tools\\run_test_report.py --hardware      (also run tests that open real audio devices)
  .venv\\Scripts\\python.exe tools\\run_test_report.py --timing-reruns 0

Outputs
  docs/test_report.md          human-readable report (test ID, description, expected, actual, status, time)
  reports/test_report.json     machine-readable rows of the main run and the timing reruns
  reports/junit.xml            JUnit XML of the main run
Manual / physical tests come from tests/manual_tests.json and are listed separately; they are
never executed by this tool and are never counted as passed. Exit code is 0 only if every executed
automated test passed in the main run and in every timing rerun.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.metadata as md
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
PKGS = ["cryptography", "numpy", "sounddevice", "PySide6-Essentials", "pytest"]
SUITES = [("tests/unit/perf/", "Phase 8 measurement unit tests (automated)"),
          ("tests/unit/", "Unit tests (automated)"),
          ("tests/integration/", "Integration tests (automated)"),
          ("tests/gui/", "GUI tests (automated, Qt offscreen)"),
          ("tests/hardware/", "Hardware tests (automated, need real audio devices)")]
ORDER = {"failed": 0, "error": 1, "passed": 2, "skipped": 3, "not run": 4}
# Phase 7 test requirements -> test IDs that cover them. "CR-02" also matches CR-02a, CR-02b, ...
COVERAGE = [
    ("Unit", "Lossless codec round trips: all 256 byte values, random PCM, empty and invalid input",
     ["CR-01c", "CR-01d", "CR-01e", "CR-01f", "CR-06b"]),
    ("Unit", "Affine worked vectors, invertibility and invalid parameters", ["CR-02"]),
    ("Unit", "Playfair worked digraph vectors, all pair rules and repeated-letter handling", ["CR-03"]),
    ("Unit", "AES-256-GCM official (NIST CAVP) vectors and round trips", ["CR-04", "CR-07a"]),
    ("Unit", "Combined Affine -> Playfair -> AES-GCM pipeline byte-for-byte round trip",
     ["CR-06a", "CR-06b", "CR-06c", "CR-07a", "SEC-01"]),
    ("Unit", "Wrong AES key and mismatched classical configuration", ["SEC-02", "SEC-03", "IT-05"]),
    ("Unit", "Tampered ciphertext, tag and AAD", ["CR-07a", "CR-08", "AT-01", "AT-02"]),
    ("Unit", "Duplicate / replayed messages", ["NT-13", "AT-03", "SEC-07..11", "SEC-14"]),
    ("Unit", "Nonce uniqueness within key scope", ["CR-04c", "CR-09", "SEC-13"]),
    ("Unit", "TCP partial reads and framing", ["NT-02", "NT-04"]),
    ("Unit", "Invalid and oversized messages",
     ["NT-01b", "NT-01c", "NT-02a", "NT-02e", "NT-05", "NT-16", "CR-06d", "CR-06e", "AT-08"]),
    ("Unit", "Audio PCM byte conversion", ["AU-02", "AU-03", "AU-04"]),
    ("Unit", "Connection lifecycle errors", ["NT-06", "NT-07", "NT-08", "NT-09"]),
    ("Integration", "Synthetic/WAV audio through all three layers and TCP, byte-for-byte",
     ["SEC-01", "IT-04", "IT-06", "GT-04"]),
    ("Integration", "Bidirectional encrypted communication", ["SEC-01", "IT-04", "IT-06", "GT-04"]),
    ("Integration", "Audio <-> TCP transport alone (plaintext test harness, localhost only)",
     ["IT-01", "IT-02a", "IT-02b", "IT-03"]),
    ("Integration", "Three independent localhost roles (separate OS processes)", ["IT-06", "IT-07"]),
    ("Integration", "Passive relay preserving valid messages", ["RL-01", "RL-02", "IT-06"]),
    ("Integration", "Controlled active simulation, endpoint detection and safe handling",
     ["AT-00", "AT-01", "AT-02", "AT-03", "AT-04", "AT-05", "AT-06", "AT-07", "AT-08", "AT-08K", "AT-09",
      "AT-10", "IT-07", "GT-05", "GT-08"]),
    ("Integration", "Interruption, reconnection with fresh session context, clean shutdown",
     ["AT-08K", "SEC-15", "NT-08a", "GT-07", "GT-11"]),
    ("Integration", "GUI wiring and application lifecycle", ["GT"]),
    ("Phase 8", "Exact three-role topology as 3 processes on 127.0.0.1, real time, 60 s both ways",
     ["IT-06", "IT-07", "IT-08"]),
    ("Phase 8", "Same software build enforced on all endpoints", ["SEC-16", "PF-07"]),
    ("Phase 8", "Measurement support: statistics, CPU/memory sampling, timestamps, metrics CSV",
     ["PF-01", "PF-02", "PF-03", "PF-04", "PF-05", "PF-06", "GT-13"]),
    ("Phase 8", "Latency method valid (single clock) and validated against a known injected delay",
     ["PF-08", "IT-09"]),
    ("Phase 8", "Benchmark-only AES harness isolated from the application", ["PF-09"]),
    ("Phase 8", "Offline deployment package: no keys, integrity manifest, offline install, path preflight",
     ["PK-01", "PK-02", "PK-03", "PK-04"]),
    ("Phase 8", "Lab tools: diagnostics (no key on relay), LAN check, evidence redaction",
     ["DG-01", "LC-01", "RD-01"]),
    ("Phase 9", "Classical-layer cryptanalysis (brute force, known plaintext, statistics) vs AES-GCM",
     ["CA-01", "CA-02", "CA-03", "CA-04"]),
]


def covers(test_id: str, ref: str) -> bool:
    base = test_id.split("[", 1)[0]
    if base == ref:
        return True
    if ref == "GT":
        return base.startswith("GT-")
    return base.startswith(ref) and len(base) > len(ref) and base[len(ref)].islower()


def run_pytest(json_path: Path, extra: list[str]) -> tuple[int, float]:
    env = dict(os.environ, SV_REPORT_JSON=str(json_path), QT_QPA_PLATFORM=os.environ.get("QT_QPA_PLATFORM", "offscreen"))
    cmd = [sys.executable, "-m", "pytest", "-p", "report_plugin", "-q", *extra]
    print(">", " ".join(cmd), flush=True)
    t0 = time.perf_counter()
    rc = subprocess.call(cmd, cwd=ROOT, env=env)
    return rc, time.perf_counter() - t0


def load_rows(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))["rows"]


def cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def counts(rows: list[dict]) -> dict[str, int]:
    c = {k: 0 for k in ORDER}
    for r in rows:
        c[r["status"]] = c.get(r["status"], 0) + 1
    return c


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hardware", action="store_true", help="also run @hardware tests (opens mic / speakers)")
    ap.add_argument("--timing-reruns", type=int, default=3, help="extra runs of @timing tests (default 3)")
    ap.add_argument("--out", default=str(ROOT / "docs" / "test_report.md"))
    args = ap.parse_args()
    REPORTS.mkdir(exist_ok=True)

    main_json = REPORTS / "run_main.json"
    main_json.unlink(missing_ok=True)
    # the report always includes the 'slow' real-time tests (Phase 8); hardware only with --hardware
    marker = ["-m", "hardware or not hardware"] if args.hardware else ["-m", "not hardware"]
    rc_main, secs_main = run_pytest(main_json, [*marker, f"--junitxml={REPORTS / 'junit.xml'}"])
    rows = load_rows(main_json)

    reruns: list[dict] = []
    for i in range(1, args.timing_reruns + 1):
        p = REPORTS / f"run_timing_{i}.json"
        p.unlink(missing_ok=True)
        rc, secs = run_pytest(p, ["-m", "timing and not hardware"])
        trows = [r for r in load_rows(p) if "timing" in r["markers"]]
        reruns.append({"run": i, "rc": rc, "seconds": secs, "rows": trows})

    manual = json.loads((ROOT / "tests" / "manual_tests.json").read_text(encoding="utf-8"))
    (REPORTS / "test_report.json").write_text(json.dumps(
        {"main": {"rc": rc_main, "seconds": secs_main, "rows": rows}, "timing_reruns": reruns, "manual": manual},
        indent=1), encoding="utf-8")

    ok = rc_main == 0 and rows and all(r["status"] in ("passed", "not run", "skipped") for r in rows)
    ok = ok and all(x["rc"] == 0 and all(r["status"] == "passed" for r in x["rows"]) for x in reruns)
    write_markdown(Path(args.out), rows, rc_main, secs_main, reruns, manual, args)
    print(f"report: {args.out}")
    c = counts(rows)
    print("main run: " + ", ".join(f"{k}={v}" for k, v in c.items()) + f" (pytest exit {rc_main}, {secs_main:.1f} s)")
    for x in reruns:
        print(f"timing rerun {x['run']}: " + ", ".join(f"{k}={v}" for k, v in counts(x["rows"]).items() if v)
              + f" (pytest exit {x['rc']})")
    return 0 if ok else 1


def write_markdown(out: Path, rows, rc_main, secs_main, reruns, manual, args) -> None:
    c = counts(rows)
    executed = c["passed"] + c["failed"] + c["error"]
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    vers = []
    for p in PKGS:
        try:
            vers.append(f"{p} {md.version(p)}")
        except md.PackageNotFoundError:
            vers.append(f"{p} (not installed)")
    L = ["# SecureVoice — Software Test Report", "",
         f"Generated by `tools/run_test_report.py` on {now}. This file is regenerated on every run; "
         "all results below are copied from the actual pytest run, nothing is typed by hand.", "",
         "## Environment", "",
         f"- Python {platform.python_version()} on {platform.system()} {platform.release()} ({platform.machine()})",
         "- " + ", ".join(vers),
         f"- Qt platform: `{os.environ.get('QT_QPA_PLATFORM', 'offscreen')}`; per-test hang watchdog "
         f"{os.environ.get('SV_TEST_TIMEOUT', '120')} s",
         "", "## Commands", "", "```powershell",
         ".venv\\Scripts\\python.exe tools\\run_test_report.py" + (" --hardware" if args.hardware else ""),
         ".venv\\Scripts\\python.exe -m pytest            # same suite, console output only",
         "```", "",
         "## Summary (main run)", "",
         "| Executed | Passed | Failed | Errors | Skipped | Not run | Wall time | pytest exit |",
         "|---:|---:|---:|---:|---:|---:|---:|---:|",
         f"| {executed} | {c['passed']} | {c['failed']} | {c['error']} | {c['skipped']} | {c['not run']} "
         f"| {secs_main:.1f} s | {rc_main} |", "",
         "Skipped and not-run tests are **not** counted as passed. \"Not run\" covers tests deselected by "
         "marker (hardware tests unless `--hardware` is given) and tests never reached.", ""]

    L += ["## Coverage of the Phase 7 test requirements", "",
          "Each requirement lists the automated tests that exercise it; the status is computed from this run "
          "(PASS only if every listed test was executed and passed).", "",
          "| Level | Requirement | Covering tests | Executed / passed | Status |", "|---|---|---|---:|---|"]
    for level, req, refs in COVERAGE:
        hit = [r for r in rows if r["id"] and any(covers(r["id"], ref) for ref in refs)]
        passed = sum(r["status"] == "passed" for r in hit)
        run = sum(r["status"] in ("passed", "failed", "error") for r in hit)
        status = ("PASS" if hit and passed == len(hit) else
                  "FAIL" if any(r["status"] in ("failed", "error") for r in hit) else "NOT RUN")
        missing = [ref for ref in refs if not any(covers(r["id"], ref) for r in hit)]
        label = ", ".join(refs) + (f" (missing: {', '.join(missing)})" if missing else "")
        L.append(f"| {level} | {cell(req)} | {cell(label)} | {run} / {passed} | {status} |")
    L.append("")

    placed: set[str] = set()
    for prefix, title in SUITES:   # first matching prefix wins, so every test appears exactly once
        sub = sorted((r for r in rows if r["nodeid"].startswith(prefix) and r["nodeid"] not in placed),
                     key=lambda r: (r["id"] or "~", r["nodeid"]))
        placed.update(r["nodeid"] for r in sub)
        if not sub:
            continue
        sc = counts(sub)
        L += [f"## {title}", "",
              "Status counts: " + ", ".join(f"{k} {v}" for k, v in sc.items() if v), "",
              "| Test ID | Description | Expected result | Actual result | Status | Time (s) |",
              "|---|---|---|---|---|---:|"]
        for r in sub:
            name = r["id"] or r["nodeid"].split("::")[-1]
            L.append(f"| {cell(name)} | {cell(r['description'])} | {cell(r['expected'])} | {cell(r['actual'])} "
                     f"| {r['status'].upper()} | {r['duration_s']:.3f} |")
        L.append("")

    if reruns:
        L += ["## Repeated runs of timing-sensitive tests", "",
              "Tests marked `timing` assert on wall-clock behaviour (throughput, keep-alive, real-time pacing) "
              f"and were rerun {len(reruns)} extra time(s) in separate pytest processes.", ""]
        ids = sorted({r["nodeid"] for x in reruns for r in x["rows"]})
        L += ["| Test | " + " | ".join(f"Run {x['run']}" for x in reruns) + " |",
              "|---|" + "---|" * len(reruns)]
        for nid in ids:
            label = next((r["id"] for x in reruns for r in x["rows"] if r["nodeid"] == nid and r["id"]), nid)
            cells = []
            for x in reruns:
                r = next((r for r in x["rows"] if r["nodeid"] == nid), None)
                cells.append(f"{r['status'].upper()} ({r['duration_s']:.2f} s)" if r else "NOT RUN")
            L.append(f"| {cell(label)} | " + " | ".join(cells) + " |")
        L.append("")

    L += ["## Manual and physical tests (not automated)", "",
          "These need people, real microphones/speakers or several laptops. They are **not** executed by "
          "this tool; the status is updated by hand only with real evidence.", "",
          "| ID | Test | Procedure | Expected | Status | Evidence |", "|---|---|---|---|---|---|"]
    for m in manual:
        L.append(f"| {m['id']} | {cell(m['title'])} | {cell(m['procedure'])} | {cell(m['expected'])} "
                 f"| {m['status']} | {cell(m['evidence']) or '—'} |")
    L.append("")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    sys.exit(main())
